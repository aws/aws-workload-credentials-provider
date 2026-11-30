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
#                          folders of the current directory
#   RELEASE_DATE           (optional) YYYY-MM-DD; today in UTC without it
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
    for _ in {1..20}; do
      size=$(curl -fsI --max-time 10 "$url" | tr -d '\r' | awk 'NR == 1 && $2 != 200 { exit 1 } tolower($1) == "content-length:" { print $2 }') || size=""
      [[ "$size" =~ ^[0-9]+$ ]] && break
      sleep 15
    done
    if [[ ! "$size" =~ ^[0-9]+$ ]]; then
      echo "::warning::$url did not become available; no binary sizes are reported"
      exit 1
    fi

    printf '{"client_name": "%s", "client_version": "%s", "os": "%s", "arch": "%s", "binary_size_bytes": %s, "release_date": "%s"}\n' \
      "$name" "$VERSION" "$os" "$arch" "$size" "$release_date" >> "$rows"
  done
done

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
