# Pulling logs from cloud storage

Logs that already sit in a bucket as files need no fetch step in Huntwright. Copy the days you want with the cloud's own tool, using your existing sign-in, and point `huntwright ingest` at the folder. Huntwright reads the files as the cloud wrote them and never sees your cloud credentials.

Both recipes below were run on 21 December 2026 against local stand-ins for the storage services, not against AWS or Azure themselves. What was run, and with which versions, is under [What was checked](#what-was-checked).

## AWS CloudTrail in S3

CloudTrail writes one small gzipped file every few minutes for each account and region, under a prefix that ends in the date:

```
s3://BUCKET/AWSLogs/ACCOUNT/CloudTrail/REGION/2026/06/06/ACCOUNT_CloudTrail_REGION_20260606T0345Z_....json.gz
```

Copy one day:

```bash
aws s3 sync s3://BUCKET/AWSLogs/ACCOUNT/CloudTrail/REGION/2026/06/06/ logs/cloudtrail/2026/06/06/
```

Copy several days in one command by including only those dates:

```bash
aws s3 sync s3://BUCKET/AWSLogs/ACCOUNT/CloudTrail/REGION/ logs/cloudtrail/ \
  --exclude "*" --include "2026/06/06/*" --include "2026/06/07/*"
```

Then ingest the folder:

```bash
huntwright ingest --case trail --input logs/cloudtrail
```

`aws s3 sync` copies only what is missing or changed, so running it again later picks up new files and nothing else.

Start from the `CloudTrail/` prefix, not from `AWSLogs/`. A sync from higher up also brings the `CloudTrail-Digest/` files, which hold hashes, not events. They do no harm (each is listed under `empty_files` in the ingest report), but they are not needed.

### A busy account: join each day first

Ingest pays a fixed cost for every file, about 80 ms, so a day of CloudTrail from a busy account (thousands of small files) loads slowly: 40,000 events in 2,000 files took 160 seconds, and the same events in two files took 6 seconds ([issue 36](https://github.com/will-bates11/huntwright/issues/36)). Until that is fixed, join each day's files into one before ingest. Gzip files can be joined end to end and stay valid, and Huntwright reads the result.

Linux, macOS, WSL or Git Bash:

```bash
mkdir -p joined
cat logs/cloudtrail/2026/06/06/*.json.gz > joined/cloudtrail-2026-06-06.json.gz
huntwright ingest --case trail --input joined
```

Windows:

```powershell
cmd /c "copy /b logs\cloudtrail\2026\06\06\*.json.gz joined\cloudtrail-2026-06-06.json.gz"
```

Pick one way, joined or not, and keep to it for a case. An event's stored id includes the file it came from, so the same records ingested once joined and once as separate files are stored twice. Detections and hunts read the deduplicated view (`events_deduped`), which folds them back into one, so alerts are not doubled, but the case file is larger than it needs to be.

### Permissions

The identity that runs `aws s3 sync` needs `s3:ListBucket` on the bucket and `s3:GetObject` on the prefix. A trail encrypted with a KMS key also needs `kms:Decrypt` on that key. Nothing needs write access.

## Azure diagnostic exports in a storage account

A diagnostic setting that sends Entra logs to a storage account writes one container for each log, named after it (`insights-logs-signinlogs`, `insights-logs-auditlogs`, and so on). Inside, there is one blob for each hour, always called `PT1H.json`, with one record on each line:

```
insights-logs-signinlogs/tenantId=TENANT/y=2026/m=06/d=06/h=03/m=00/PT1H.json
```

Copy one day of one log with the Azure CLI:

```bash
az storage blob download-batch --account-name ACCOUNT --auth-mode login \
  --source insights-logs-signinlogs --destination logs/azure/insights-logs-signinlogs \
  --pattern "tenantId=TENANT/y=2026/m=06/d=06/*"
```

Repeat for each container you want, then ingest the folder:

```bash
huntwright ingest --case entra --input logs/azure
```

Keep the folders the download makes. Every blob has the same name, and the folders are what tell them apart.

The blob for the current hour is still being written. Download that day again later and ingest again: the records already in the case are left as they are, and only the new lines are added.

`azcopy copy "https://ACCOUNT.blob.core.windows.net/insights-logs-signinlogs/tenantId=TENANT/y=2026/m=06/d=06?SAS" logs/azure/ --recursive` should do the same job and is faster for large downloads. It was not run for this guide.

### Permissions

With `--auth-mode login`, the signed-in identity needs the Storage Blob Data Reader role on the storage account or on each container. A shared access signature needs read and list permission on the container. Nothing needs write access.

## Running it again

Ingesting a folder again is safe. Each file's events are replaced by what the file now holds, so files you have already ingested do not add events a second time, and a file that has grown adds only its new records.

The ingest report's `stored` number is the number of events written from the files it read, not the number that are new, so it does not drop on a repeat. To see whether a run added anything, compare the event count before and after:

```bash
huntwright hunt --case trail --query "SELECT count(*) FROM events"
```

## What was checked

Run on 21 December 2026 on Windows 11, with the tools in Docker.

| Recipe | Stand-in for the service | Tool | Result |
| --- | --- | --- | --- |
| One day of CloudTrail | moto 5.2.7 S3 server | AWS CLI 2.44.5 | 40 files copied, 1,000 events ingested |
| Two days by `--include` | same | same | 80 files, 2,000 events |
| Sync and ingest again | same | same | nothing copied, still 2,000 events |
| Whole tree with digest files | same | same | 3,000 events; 3 digest files listed as empty |
| A day joined with `cat` and with `copy /b` | none (local files) | | same 20,000 events as the separate files |
| One day of sign-in and audit logs | Azurite 3.38.0 | Azure CLI 2.94.1 | 48 blobs, 480 events; still 480 after a second ingest |
| A blob that grew by one record | same | same | 481 events |

Not checked: a real AWS account or Azure tenant, `--auth-mode login` (the emulator was reached with its fixed development key), a KMS-encrypted trail, `azcopy`, and CloudTrail from an organization trail, whose prefix has an extra organization id.
