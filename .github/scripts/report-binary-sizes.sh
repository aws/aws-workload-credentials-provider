#!/usr/bin/env bash
# Writes one row for each binary that a release vends to an S3 Tables table.
#
# Sizes are read from the public download host, so the Windows rows are the
# signed binaries. The rows go to the table in one PutRows request.
#
# Environment:
#   VERSION                the released version, x.y.z
#   ARTIFACTS_URL          base URL of the download host
#   SIZE_REPORT_TABLE_ARN  ARN of the table; nothing is done when it is empty
#   TARGETS                (optional) space-separated target triples; without
#                          it the targets are the artifacts/aws-wcp-<target>/
#                          folders of the current directory. Setting it marks
#                          a resend for a version released earlier.
#   RELEASE_DATE           (optional) YYYY-MM-DD; today in UTC without it
#
# A release must have every binary: if one does not become available, nothing
# is written. A resend looks up to twice for each binary, and the last look
# decides. When that look answers 403, the download host's answer for a
# missing object, for the watcher of every target, the report has the provider
# only. A missing provider, a watcher missing for some targets only and a last
# look that fails in any other way write nothing.
#
# Exits 0 when the table accepted every row or no table is set, and non-zero
# otherwise. Rows are appended, so a second run for a version writes its rows
# a second time.
set -euo pipefail

if [[ -z "${SIZE_REPORT_TABLE_ARN:-}" ]]; then
  echo "::notice::RELEASE_SIZE_REPORT_TABLE_ARN is not set; no binary sizes are reported"
  exit 0
fi

# The AWS CLI on the runner image can predate the put-rows command.
sudo aws update || echo "::warning::The AWS CLI could not be updated"

rows="binary-sizes.ndjson"
release_date="${RELEASE_DATE:-$(date -u +%F)}"
: > "$rows"

if [[ -n "${TARGETS:-}" ]]; then
  read -r -a targets <<< "$TARGETS"
else
  targets=()
  for dir in artifacts/aws-wcp-*/; do
    target="${dir#artifacts/aws-wcp-}"
    targets+=("${target%/}")
  done
fi
if [[ ${#targets[@]} -eq 0 ]]; then
  echo "::warning::No targets; no binary sizes are reported"
  exit 1
fi

# A release waits for each binary to appear. A resend looks twice, the second
# time past a cached miss or a transient error.
attempts=20
if [[ -n "${TARGETS:-}" ]]; then
  attempts=2
fi
watchers=0
no_watcher=()

for target in "${targets[@]}"; do
  case "$target" in
    *windows*) os=windows; ext=.exe ;;
    *linux*) os=linux; ext="" ;;
    *)
      echo "::warning::Unknown target $target; no binary sizes are reported"
      exit 1
      ;;
  esac
  case "${target%%-*}" in
    aarch64) arch=arm64 ;;
    *) arch="${target%%-*}" ;;
  esac

  for binary in "aws-workload-credentials-provider $VERSION/$target" "wcp-watcher watcher/$VERSION/$target"; do
    name="${binary% *}"
    url="$ARTIFACTS_URL/${binary#* }/$name$ext"

    # A signed Windows binary reaches the download host a few seconds
    # after its upload, and the host caches a miss for 10 seconds.
    # Only a 200 response counts: an error page has a length too.
    size=""
    status=""
    for ((attempt = 1; attempt <= attempts; attempt++)); do
      headers=$(curl -sI --max-time 10 "$url" | tr -d '\r') || headers=""
      status=$(awk 'NR == 1 { print $2 }' <<< "$headers")
      size=""
      if [[ "$status" == 200 ]]; then
        size=$(awk 'tolower($1) == "content-length:" { print $2 }' <<< "$headers")
      fi
      [[ "$size" =~ ^[0-9]+$ ]] && break
      if [[ $attempt -lt $attempts ]]; then
        sleep 15
      fi
    done
    if [[ ! "$size" =~ ^[0-9]+$ ]]; then
      if [[ "$name" == wcp-watcher && -n "${TARGETS:-}" && "$status" == 403 ]]; then
        no_watcher+=("$target")
        continue
      fi
      echo "::warning::$url did not become available; no binary sizes are reported"
      exit 1
    fi
    [[ "$name" == wcp-watcher ]] && watchers=$((watchers + 1))

    printf '{"client_name": "%s", "client_version": "%s", "os": "%s", "arch": "%s", "binary_size_bytes": %s, "release_date": "%s"}\n' \
      "$name" "$VERSION" "$os" "$arch" "$size" "$release_date" >> "$rows"
  done
done

# A version released before the watcher existed has none for any target. A
# watcher that some targets have and others lack is an incomplete release.
if [[ ${#no_watcher[@]} -gt 0 ]]; then
  if [[ $watchers -gt 0 ]]; then
    echo "::warning::No watcher was found for ${no_watcher[*]} of version $VERSION; no binary sizes are reported"
    exit 1
  fi
  echo "::warning::No watcher was found for version $VERSION; the report has the provider's sizes only"
fi

cat "$rows"
expected=$(grep -c '' "$rows")
# PutRows does not deduplicate, so a retried request could write the rows twice.
if ! accepted=$(AWS_MAX_ATTEMPTS=1 aws s3tables put-rows \
    --region "$(cut -d: -f4 <<< "$SIZE_REPORT_TABLE_ARN")" \
    --table-arn "$SIZE_REPORT_TABLE_ARN" \
    --payload-format JSON \
    --payload "fileb://$rows" \
    --query acceptedRows --output text); then
  echo "::warning::aws s3tables put-rows failed; the rows may or may not be written, so check the table before sending them again"
  exit 1
fi
if [[ "$accepted" != "$expected" ]]; then
  echo "::warning::The table accepted $accepted of $expected rows"
  exit 1
fi
