import json
import os
import time
from datetime import datetime, timedelta, timezone
from datetime import time as dt_time

import boto3
import requests
from botocore.exceptions import ClientError

# Configuration
# Set these in your environment or a .env file (see .env.example)
SECRET_NAME             = os.environ.get("AWS_SECRET_NAME", "your-secret-name")
AWS_REGION              = os.environ.get("AWS_REGION", "us-east-1")
S3_BUCKET               = os.environ.get("S3_BUCKET", "your-s3-bucket-name")
TENABLE_ACCESS_KEY_NAME = os.environ.get("TENABLE_ACCESS_KEY_NAME", "Access-Key")
TENABLE_SECRET_KEY_NAME = os.environ.get("TENABLE_SECRET_KEY_NAME", "Secret-Key")

BASE_URL             = "https://cloud.tenable.com"
ACCOUNTS_ENDPOINT    = os.environ.get("TENABLE_ACCOUNTS_ENDPOINT", "")
CHILD_KEYS_ENDPOINT  = os.environ.get("TENABLE_CHILD_KEYS_ENDPOINT", "")

# Date helpers
today                    = datetime.now(timezone.utc).date()
last_day_previous_month  = today.replace(day=1) - timedelta(days=1)
first_day_previous_month = last_day_previous_month.replace(day=1)


# Input / Auth
def get_valid_date_input(prompt: str, default_date: datetime.date) -> datetime.date:
    """
    Prompts for a date in YYYY-MM-DD format, returning the default if input is empty.

    Args:
        prompt:       Text shown to the user
        default_date: Fallback date if the user presses enter
    """
    while True:
        user_input = input(prompt)
        if not user_input:
            return default_date
        try:
            return datetime.strptime(user_input, "%Y-%m-%d").date()
        except ValueError:
            print("Invalid date format. Please use YYYY-MM-DD.")


def get_secret() -> str:
    """
    Retrieves Tenable API keys from AWS Secrets Manager and returns them
    formatted for the X-ApiKeys header.
    Requires IAM permissions for secretsmanager:GetSecretValue.
    """
    session = boto3.session.Session()
    client  = session.client(service_name="secretsmanager", region_name=AWS_REGION)

    try:
        response = client.get_secret_value(SecretId=SECRET_NAME)
    except ClientError as e:
        raise e

    api_keys   = json.loads(response["SecretString"])
    access_key = api_keys[TENABLE_ACCESS_KEY_NAME]
    secret_key = api_keys[TENABLE_SECRET_KEY_NAME]
    return f"accessKey={access_key}; secretKey={secret_key}"


def _auth_headers(api_keys: str) -> dict:
    return {
        "X-ApiKeys": api_keys,
        "Content-Type": "application/json",
    }


# Account helpers
def check_if_expired(account: dict) -> bool:
    """
    Returns True if the Tenable account's license has expired.

    Args:
        account: Account dict from the Tenable accounts API
    """
    return account["license_expiration_date"] < int(time.time())


def get_accounts(api_keys: str) -> dict:
    """
    Queries all active (non-expired) child accounts.

    Args:
        api_keys: Tenable API keys formatted as "accessKey=x; secretKey=y"

    Returns:
        Dict of {account_name: account_uuid} for all active accounts
    """
    url      = f"{BASE_URL}{ACCOUNTS_ENDPOINT}"
    headers  = _auth_headers(api_keys)

    try:
        print("Querying accounts...")
        response = requests.get(url, headers=headers)
        response.raise_for_status()
        data = response.json()

        account_dict = {}
        for account in data["accounts"]:
            if not check_if_expired(account):
                account_dict[account["custom_name"]] = account["uuid"]

        print(f"Queried {len(account_dict)} active accounts.\n")
        return account_dict

    except requests.exceptions.HTTPError as e:
        print(f"HTTP error querying accounts: {response.status_code} - {e}")
        raise
    except Exception as e:
        print(f"Error querying accounts: {e}")
        raise


def generate_auth_keys(api_keys: str, container_uuid: str) -> str:
    """
    Generates short-lived auth keys for a given child account.

    Args:
        api_keys:       Tenable API keys
        container_uuid: UUID of the child account to generate keys for

    Returns:
        Auth keys formatted as "accessKey=x; secretKey=y"
    """
    url     = f"{BASE_URL}{CHILD_KEYS_ENDPOINT}"
    headers = _auth_headers(api_keys)
    payload = {
        "keys_validity_duration_seconds": 3600,
        "child_container_uuid": container_uuid,
    }

    try:
        print("Generating auth keys...")
        response = requests.post(url, json=payload, headers=headers)
        response.raise_for_status()
        data = response.json()
        print("Successfully generated auth keys.")
        return f"accessKey={data['access_key']}; secretKey={data['secret_key']}"

    except requests.exceptions.HTTPError as e:
        print(f"HTTP error generating auth keys: {response.status_code} - {e}")
        raise
    except Exception as e:
        print(f"Error generating auth keys: {e}")
        raise


# Asset helpers
def has_scan_not_agent(sources: list) -> bool:
    source_names = {s["name"] for s in sources}
    return "NESSUS_SCAN" in source_names and "NESSUS_AGENT" not in source_names


def has_agent(sources: list) -> bool:
    return "NESSUS_AGENT" in {s["name"] for s in sources}


def query_asset_count(auth_keys: str, account_name: str) -> dict:
    """
    Queries and categorizes all assets for a given Tenable tenant.

    Counts licensed/unlicensed agents, scanned hosts, and web apps.

    Args:
        auth_keys:    Auth keys for the target tenant
        account_name: Name used as the key in the returned dict

    Returns:
        Dict of {account_name: {asset_count, licensed_agents, unlicensed_agents, ...}}
    """
    url     = f"{BASE_URL}/assets/v2/export"
    headers = _auth_headers(auth_keys)
    payload = {
        "chunk_size": 5000,
        "filters": {
            "types": ["webapp", "host"],
            "is_terminated": False,
        },
    }

    try:
        response = requests.post(url, headers=headers, json=payload)
        response.raise_for_status()
        export_uuid = response.json().get("export_uuid")

        # Poll until export finishes
        status_url = f"{BASE_URL}/assets/export/{export_uuid}/status"
        while True:
            status_response = requests.get(status_url, headers=headers)
            status_response.raise_for_status()
            status_data = status_response.json()

            if status_data["status"] == "FINISHED":
                print("Asset export finished.")
                break
            elif status_data["status"] == "FAILED":
                print("Asset export failed.")
                return {}
            else:
                print("Asset export in progress, waiting...")
                time.sleep(5)

        asset_counts = {
            account_name: {
                "asset_count": 0,
                "licensed_agents": 0, "unlicensed_agents": 0,
                "licensed_webapps": 0, "unlicensed_webapps": 0,
                "licensed_scanned_hosts": 0, "unlicensed_scanned_hosts": 0,
            }
        }
        entry = asset_counts[account_name]

        for chunk_id in status_data["chunks_available"]:
            chunk_url      = f"{BASE_URL}/assets/export/{export_uuid}/chunks/{chunk_id}"
            chunk_response = requests.get(chunk_url, headers=headers)
            chunk_response.raise_for_status()

            for asset in chunk_response.json():
                entry["asset_count"] += 1

                is_licensed  = asset.get("is_licensed", False)
                asset_types  = asset.get("types", [])
                sources      = asset.get("sources", [])
                license_key  = "licensed" if is_licensed else "unlicensed"

                if "host" in asset_types:
                    if has_agent(sources):
                        entry[f"{license_key}_agents"] += 1
                    if has_scan_not_agent(sources):
                        entry[f"{license_key}_scanned_hosts"] += 1
                elif "webapp" in asset_types:
                    entry[f"{license_key}_webapps"] += 1

        return asset_counts

    except requests.exceptions.HTTPError as e:
        print(f"HTTP error querying assets: {response.status_code} - {e}")
        raise
    except Exception as e:
        print(f"Error querying assets: {e}")
        raise


# Vulnerability helpers
def query_vuln_api(auth_keys: str, request_body: dict) -> dict:
    """
    Triggers a Tenable vulnerability export and returns all results.

    Args:
        auth_keys:    Auth keys for the target tenant
        request_body: Export filter payload

    Returns:
        Dict with keys "vulnerabilities" (list) and "summary" (total count)
    """
    url     = f"{BASE_URL}/vulns/export"
    headers = _auth_headers(auth_keys)

    try:
        response = requests.post(url, headers=headers, json=request_body)
        response.raise_for_status()
        export_uuid = response.json().get("export_uuid")

        status_url = f"{BASE_URL}/vulns/export/{export_uuid}/status"
        while True:
            status_response = requests.get(status_url, headers=headers)
            status_response.raise_for_status()
            status_data = status_response.json()

            if status_data["status"] == "FINISHED":
                print("Vulnerability export finished.")
                break
            elif status_data["status"] == "FAILED":
                print("Vulnerability export failed.")
                return None
            else:
                print("Vulnerability export in progress, waiting...")
                time.sleep(5)

        vuln_data = {"vulnerabilities": [], "summary": {"total_vulnerabilities": 0}}

        for chunk_id in status_data["chunks_available"]:
            chunk_url      = f"{BASE_URL}/vulns/export/{export_uuid}/chunks/{chunk_id}"
            chunk_response = requests.get(chunk_url, headers=headers)
            chunk_response.raise_for_status()

            for vuln in chunk_response.json():
                vuln_data["vulnerabilities"].append(vuln)
                vuln_data["summary"]["total_vulnerabilities"] += 1

        return vuln_data

    except Exception as e:
        print(f"Error querying vulnerability export API: {e}")
        raise


def query_fixed_vuln_count(auth_keys: str, start_date: int, end_date: int) -> int:
    """
    Returns the count of vulnerabilities fixed within the given date range.

    Args:
        auth_keys:  Auth keys for the target tenant
        start_date: Unix timestamp for range start
        end_date:   Unix timestamp for range end
    """
    request_body = {
        "num_assets": 1000,
        "filters": {
            "severity": ["low", "medium", "high", "critical"],
            "state": ["fixed"],
            "last_found": start_date,
            "source": ["AGENT"],
        },
        "include_unlicensed": True,
    }

    vuln_data = query_vuln_api(auth_keys, request_body)
    count = 0

    try:
        for vuln in vuln_data["vulnerabilities"]:
            last_found_str = vuln["last_found"]
            if "." in last_found_str:
                last_found = datetime.strptime(last_found_str.replace("Z", "000Z"), "%Y-%m-%dT%H:%M:%S.%fZ")
            else:
                last_found = datetime.strptime(last_found_str, "%Y-%m-%dT%H:%M:%SZ")

            if int(last_found.timestamp()) <= end_date:
                count += 1

        return count

    except Exception as e:
        print(f"Error parsing fixed vuln count: {e}")
        raise


def query_active_vuln_count(auth_keys: str) -> dict:
    """
    Returns active vulnerability counts bucketed by severity and age.

    Age buckets: 0-7, 8-14, 15-30, 31-60, 61-90, 90+ days since first_found.

    Args:
        auth_keys: Auth keys for the target tenant
    """
    now              = datetime.now()
    time_7_days_ago  = int((now - timedelta(days=7)).timestamp())
    time_14_days_ago = int((now - timedelta(days=14)).timestamp())
    time_30_days_ago = int((now - timedelta(days=30)).timestamp())
    time_60_days_ago = int((now - timedelta(days=60)).timestamp())
    time_90_days_ago = int((now - timedelta(days=90)).timestamp())

    request_body = {
        "num_assets": 1000,
        "filters": {
            "severity": ["low", "medium", "high", "critical"],
            "state": ["OPEN", "REOPENED"],
            "severity_modification_type": ["NONE", "RECASTED"],
            "since": 0,
        },
        "include_unlicensed": True,
    }

    vuln_data = query_vuln_api(auth_keys, request_body)
    buckets   = ["90+ Days", "61-90 Days", "31-60 Days", "15-30 Days", "8-14 Days", "0-7 Days"]
    data = {sev: {b: 0 for b in buckets} for sev in ["critical", "high", "medium", "low"]}

    print(f"Total active vulns queried: {vuln_data['summary']['total_vulnerabilities']}")

    try:
        for vuln in vuln_data["vulnerabilities"]:
            first_found_str = vuln["first_found"]
            if "." in first_found_str:
                first_found = datetime.strptime(first_found_str.replace("Z", "000Z"), "%Y-%m-%dT%H:%M:%S.%fZ")
            else:
                first_found = datetime.strptime(first_found_str, "%Y-%m-%dT%H:%M:%SZ")

            timestamp = int(first_found.timestamp())
            severity  = vuln["severity"]

            if timestamp >= time_7_days_ago:
                data[severity]["0-7 Days"] += 1
            elif timestamp >= time_14_days_ago:
                data[severity]["8-14 Days"] += 1
            elif timestamp >= time_30_days_ago:
                data[severity]["15-30 Days"] += 1
            elif timestamp >= time_60_days_ago:
                data[severity]["31-60 Days"] += 1
            elif timestamp >= time_90_days_ago:
                data[severity]["61-90 Days"] += 1
            else:
                data[severity]["90+ Days"] += 1

        return data

    except Exception as e:
        print(f"Error parsing active vuln count: {e}")
        raise


# Web App Scan helpers
def get_scan_ids(auth_keys: str, start_date: int) -> dict:
    """
    Returns the 10 most recent non-trashed web app scans finalized after start_date.

    Handles offset-based pagination and duplicate scan names.

    Args:
        auth_keys:  Auth keys for the target tenant
        start_date: Unix timestamp — only include scans finalized after this date

    Returns:
        Dict of {scan_name: scan_id} for up to 10 most recent scans
    """
    headers    = {"accept": "application/json", "X-ApiKeys": auth_keys}
    offset     = 0
    all_scans  = []

    try:
        while True:
            url      = f"{BASE_URL}/was/v2/configs/search?limit=100&offset={offset}"
            response = requests.post(url, headers=headers)
            response.raise_for_status()
            data = response.json()

            total   = data["pagination"]["total"]
            limit   = data["pagination"]["limit"]

            for scan in data["items"]:
                if not scan["in_trash"] and scan.get("last_scan") and scan["last_scan"].get("scan_id"):
                    finalized_str = scan["last_scan"].get("finalized_at", "")
                    if finalized_str:
                        parts = finalized_str.replace("Z", "").split(".")
                        truncated = f"{parts[0]}.{parts[1][:6]}Z" if "." in finalized_str else finalized_str
                        fmt = "%Y-%m-%dT%H:%M:%S.%fZ" if "." in truncated else "%Y-%m-%dT%H:%M:%SZ"
                        finalized_at = int(datetime.strptime(truncated, fmt).timestamp())

                        if finalized_at > start_date:
                            all_scans.append(scan)

            if total > offset + limit:
                offset += limit
            else:
                break

        all_scans.sort(key=lambda x: x.get("last_scan", {}).get("finalized_at", ""), reverse=True)
        recent_scans = all_scans[:10]
        print(f"Found {len(all_scans)} non-trashed scans. Using {len(recent_scans)} most recent.")

        scan_ids    = {}
        name_counts = {}
        for scan in recent_scans:
            base_name = scan["name"]
            scan_id   = scan["last_scan"]["scan_id"]
            if base_name in name_counts:
                name_counts[base_name] += 1
                scan_ids[f"{base_name} ({name_counts[base_name]})"] = scan_id
            else:
                name_counts[base_name] = 0
                scan_ids[base_name] = scan_id

        return scan_ids

    except requests.exceptions.RequestException as e:
        print(f"Error querying web app scans: {e}")
        raise
    except Exception as e:
        print(f"Error fetching scan IDs: {e}")
        raise


def get_scan_vulns(auth_keys: str, scan_id: str) -> dict:
    """
    Returns vulnerability counts by severity for a given web app scan (excludes info).

    Args:
        auth_keys: Auth keys for the target tenant
        scan_id:   Web app scan ID to query
    """
    headers = {"accept": "application/json", "X-ApiKeys": auth_keys}
    offset  = 0
    result  = {"low": 0, "medium": 0, "high": 0, "critical": 0}

    try:
        while True:
            url      = f"{BASE_URL}/was/v2/scans/{scan_id}/vulnerabilities/search?limit=200&offset={offset}"
            response = requests.post(url, headers=headers)
            response.raise_for_status()
            data = response.json()

            total = data["pagination"]["total"]
            limit = data["pagination"]["limit"]

            for vuln in data["items"]:
                severity = vuln["severity"]
                if severity != "info":
                    result[severity] += 1

            if total > offset + limit:
                offset += limit
            else:
                break

        return result

    except requests.exceptions.RequestException as e:
        print(f"Error querying scan vulnerabilities: {e}")
        raise
    except Exception as e:
        print(f"Error fetching scan vulns: {e}")
        raise


# S3 upload
def upload_json_to_s3(data: dict, bucket_name: str, file_key: str) -> None:
    """
    Uploads a dictionary as a JSON file to an S3 bucket.

    Args:
        data:        Python dict to serialize and upload
        bucket_name: Target S3 bucket name
        file_key:    S3 object key, e.g. "012025.json"
    """
    s3_client = boto3.client("s3")
    try:
        response = s3_client.put_object(
            Bucket=bucket_name,
            Key=file_key,
            Body=json.dumps(data, indent=4),
            ContentType="application/json",
        )
        status = response["ResponseMetadata"]["HTTPStatusCode"]
        if status == 200:
            print(f"Successfully uploaded {file_key} to s3://{bucket_name}")
        else:
            print(f"Unexpected S3 status: {status}")
    except Exception as e:
        print(f"Error uploading to S3: {e}")
        raise


# Main
def process_accounts():
    # Retrieve credentials
    api_keys = get_secret()

    start_date = get_valid_date_input(
        f"Start date YYYY-MM-DD (enter for {first_day_previous_month}): ",
        first_day_previous_month,
    )
    end_date = get_valid_date_input(
        f"End date YYYY-MM-DD (enter for {last_day_previous_month}): ",
        last_day_previous_month,
    )

    start_date_utc = datetime.combine(start_date, dt_time(0, 0), tzinfo=timezone.utc)
    end_date_utc   = datetime.combine(end_date, dt_time(23, 59, 59), tzinfo=timezone.utc)
    start_ts       = int(start_date_utc.timestamp())
    end_ts         = int(end_date_utc.timestamp())

    print(f"\nReporting period: {start_date} → {end_date}\n")

    account_dict = get_accounts(api_keys)
    result_json  = {"accounts": {}}

    for account, uuid in account_dict.items():
        print(f"Account: {account}")
        auth_keys = generate_auth_keys(api_keys, uuid)
        values    = {}

        asset_counts             = query_asset_count(auth_keys, account)
        values["asset_info"]     = asset_counts.get(account, {})

        web_app_scans = get_scan_ids(auth_keys, start_ts)
        if web_app_scans:
            values["Web App Scans"] = {}
            for name, scan_id in web_app_scans.items():
                scan_vulns = get_scan_vulns(auth_keys, scan_id=scan_id)
                print(f"{name} vulns: {scan_vulns}")
                values["Web App Scans"][name] = scan_vulns

        total_fixed_vulns            = query_fixed_vuln_count(auth_keys, start_ts, end_ts)
        print(f"Total fixed vulnerabilities: {total_fixed_vulns}")
        values["total_fixed_vulns"]  = total_fixed_vulns

        active_vuln_table            = query_active_vuln_count(auth_keys)
        print(f"Active vulnerability table:\n{active_vuln_table}\n")
        values["active_vuln_table"]  = active_vuln_table

        result_json["accounts"][account] = values

    file_name = start_date.strftime("%m%Y") + ".json"

    with open(file_name, "w") as f:
        json.dump(result_json, f, indent=4)
    print(f"Report saved locally: {file_name}")

    upload_json_to_s3(result_json, S3_BUCKET, file_name)


def main():
    process_accounts()


if __name__ == "__main__":
    main()
