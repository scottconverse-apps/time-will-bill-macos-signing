#!/bin/bash
# Sign, notarize and staple the Time Will Bill macOS package.
#
# Usage:
#   UNSIGNED_PKG=packaging/dist/TimeWillBill-0.1.0-macos-arm64.pkg \
#     packaging/macos/sign.sh [unsigned.pkg]
#
# Secrets come from the environment:
#   MACOS_CERT_APP_P12_BASE64
#   MACOS_CERT_INSTALLER_P12_BASE64
#   MACOS_CERT_P12_PASSWORD
#   APPLE_TEAM_ID
#   APPLE_API_KEY_P8_BASE64
#   APPLE_API_KEY_ID
#   APPLE_API_ISSUER_ID
#   RUNNER_TEMP
# Optional: UNSIGNED_PKG, SIGNED_DIR.
# This script never prints a secret.
set -e -o pipefail
export LC_ALL=C

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

: "${RUNNER_TEMP:?RUNNER_TEMP is required}"
: "${MACOS_CERT_APP_P12_BASE64:?MACOS_CERT_APP_P12_BASE64 is required}"
: "${MACOS_CERT_INSTALLER_P12_BASE64:?MACOS_CERT_INSTALLER_P12_BASE64 is required}"
: "${MACOS_CERT_P12_PASSWORD:?MACOS_CERT_P12_PASSWORD is required}"
: "${APPLE_TEAM_ID:?APPLE_TEAM_ID is required}"
: "${APPLE_API_KEY_P8_BASE64:?APPLE_API_KEY_P8_BASE64 is required}"
: "${APPLE_API_KEY_ID:?APPLE_API_KEY_ID is required}"
: "${APPLE_API_ISSUER_ID:?APPLE_API_ISSUER_ID is required}"

PKG_IDENTIFIER="${PKG_IDENTIFIER:-org.forkcommons.timewillbill}"
UNSIGNED_PKG="${1:-${UNSIGNED_PKG:-}}"
[ -n "$UNSIGNED_PKG" ] || fail "give the unsigned package as the argument or in UNSIGNED_PKG"
[ -f "$UNSIGNED_PKG" ] || fail "unsigned package not found: $UNSIGNED_PKG"

PKG_BASENAME="$(/usr/bin/basename "$UNSIGNED_PKG")"
SIGNED_DIR="${SIGNED_DIR:-$RUNNER_TEMP/signed}"
SIGNED_PKG="$SIGNED_DIR/$PKG_BASENAME"

case "$SIGNED_DIR" in
  "$RUNNER_TEMP"/*) ;;
  *) fail "SIGNED_DIR must be under RUNNER_TEMP" ;;
esac
case "$SIGNED_DIR" in
  *..* ) fail "SIGNED_DIR must not contain .." ;;
esac
command -v jq >/dev/null 2>&1 || fail "jq is required"

umask 077
WORK_DIR="$(mktemp -d "$RUNNER_TEMP/twb-sign.XXXXXX")"
ORIGINAL_SEARCH_LIST=()
SEARCH_LIST_CHANGED=0
KEYCHAIN=""
TOTAL_MACHO_SIGNED=0
TOTAL_MACHO_VERIFIED=0

cleanup() {
  set +e
  if [ "$SEARCH_LIST_CHANGED" -eq 1 ] && [ "${#ORIGINAL_SEARCH_LIST[@]}" -gt 0 ]; then
    security list-keychains -d user -s "${ORIGINAL_SEARCH_LIST[@]}" >/dev/null 2>&1
  fi
  if [ -n "$KEYCHAIN" ] && [ -e "$KEYCHAIN" ]; then
    security delete-keychain "$KEYCHAIN" >/dev/null 2>&1
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

save_user_search_list() {
  local line
  while IFS= read -r line; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in
      '"'*'"')
        line="${line#'"'}"; line="${line%'"'}"
        ;;
    esac
    if [ -n "$line" ]; then
      ORIGINAL_SEARCH_LIST+=("$line")
    fi
  done < <(security list-keychains -d user)
}

APP_P12="$WORK_DIR/app.p12"
INSTALLER_P12="$WORK_DIR/installer.p12"
API_KEY_P8="$WORK_DIR/AuthKey.p8"

printf '%s' "$MACOS_CERT_APP_P12_BASE64" | /usr/bin/base64 -D > "$APP_P12"
printf '%s' "$MACOS_CERT_INSTALLER_P12_BASE64" | /usr/bin/base64 -D > "$INSTALLER_P12"
printf '%s' "$APPLE_API_KEY_P8_BASE64" | /usr/bin/base64 -D > "$API_KEY_P8"
chmod 600 "$APP_P12" "$INSTALLER_P12" "$API_KEY_P8"

KEYCHAIN_PASSWORD="$(/usr/bin/openssl rand -hex 32)"
KEYCHAIN="$WORK_DIR/twb-signing-$(/usr/bin/openssl rand -hex 8).keychain-db"
security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security set-keychain-settings -lut 21600 "$KEYCHAIN"
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
security import "$APP_P12" -k "$KEYCHAIN" -P "$MACOS_CERT_P12_PASSWORD" -T /usr/bin/codesign
security import "$INSTALLER_P12" -k "$KEYCHAIN" -P "$MACOS_CERT_P12_PASSWORD" -T /usr/bin/productsign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN" >/dev/null
save_user_search_list
security list-keychains -d user -s "$KEYCHAIN" "${ORIGINAL_SEARCH_LIST[@]}" >/dev/null
SEARCH_LIST_CHANGED=1

APP_IDENTITY="${APP_IDENTITY:-$(security find-identity -v -p codesigning "$KEYCHAIN" | /usr/bin/sed -n 's/.*"\(Developer ID Application: .*\)"/\1/p' | /usr/bin/head -n 1)}"
INSTALLER_IDENTITY="${INSTALLER_IDENTITY:-$(security find-identity -v "$KEYCHAIN" | /usr/bin/sed -n 's/.*"\(Developer ID Installer: .*\)"/\1/p' | /usr/bin/head -n 1)}"
[ -n "$APP_IDENTITY" ] || fail "missing Developer ID Application identity"
[ -n "$INSTALLER_IDENTITY" ] || fail "missing Developer ID Installer identity"
printf '%s' "$APP_IDENTITY" | grep -F -- "($APPLE_TEAM_ID)" >/dev/null || fail "Application identity is not for APPLE_TEAM_ID"
printf '%s' "$INSTALLER_IDENTITY" | grep -F -- "($APPLE_TEAM_ID)" >/dev/null || fail "Installer identity is not for APPLE_TEAM_ID"

verify_package_info() {
  local f="$1"
  local info_line
  [ -f "$f" ] || fail "missing PackageInfo: $f"
  grep -Fq '<pkg-info' "$f" || fail "PackageInfo missing pkg-info"
  grep -Fq "identifier=\"$PKG_IDENTIFIER\"" "$f" || fail "PackageInfo identifier mismatch"
  grep -Fq 'install-location="/"' "$f" || fail "PackageInfo install-location is not /"
  info_line="$(grep -m 1 -F '<pkg-info' "$f")"
  PKG_VERSION="$(printf '%s' "$info_line" | /usr/bin/sed -n 's/.*[[:space:]]version="\([^"]*\)".*/\1/p')"
  [ -n "$PKG_VERSION" ] || fail "PackageInfo has no version"
}

is_macho_runtime() {
  local f="${1-}"
  local magic
  [ -n "$f" ] && [ -f "$f" ] || return 1
  magic=$(/usr/bin/od -An -tx1 -N4 -v "$f" 2>/dev/null | /usr/bin/tr -d '[:space:]')
  case "$magic" in
    feedface|cefaedfe|feedfacf|cffaedfe|cafebabe|bebafeca|cafebabf|bfbafeca) ;;
    *) return 1 ;;
  esac
  /usr/bin/otool -hv "$f" 2>/dev/null | /usr/bin/awk '$5 ~ /^(EXECUTE|DYLIB|BUNDLE)$/ { f=1 } END { exit f ? 0 : 1 }'
}

verify_signature() {
  local path="$1"
  local info
  /usr/bin/codesign --verify --strict --verbose=2 "$path" >/dev/null 2>&1 || fail "codesign verify failed: $path"
  info="$(/usr/bin/codesign -dv --verbose=4 "$path" 2>&1)"
  printf '%s' "$info" | grep -F -- "Authority=$APP_IDENTITY" >/dev/null || fail "wrong signing authority: $path"
  printf '%s' "$info" | grep -F -- "TeamIdentifier=$APPLE_TEAM_ID" >/dev/null || fail "missing team identifier: $path"
  printf '%s' "$info" | grep -F -- "Timestamp=" >/dev/null || fail "missing timestamp: $path"
  printf '%s' "$info" | grep -F -- "flags=0x10000(runtime)" >/dev/null || fail "hardened runtime missing: $path"
}

sign_macho_files() {
  local root="$1"
  local file_path
  while IFS= read -r -d '' file_path; do
    if is_macho_runtime "$file_path"; then
      /usr/bin/codesign --force --options runtime --timestamp --sign "$APP_IDENTITY" --keychain "$KEYCHAIN" "$file_path"
      verify_signature "$file_path"
      TOTAL_MACHO_SIGNED=$((TOTAL_MACHO_SIGNED + 1))
    fi
  done < <(find "$root" -type f -print0)
}

verify_macho_files() {
  local root="$1"
  local file_path
  local bad=0
  while IFS= read -r -d '' file_path; do
    if is_macho_runtime "$file_path"; then
      if verify_signature "$file_path"; then
        TOTAL_MACHO_VERIFIED=$((TOTAL_MACHO_VERIFIED + 1))
      else
        echo "BAD_SIG: $file_path" >&2
        bad=1
      fi
    fi
  done < <(find "$root" -type f -print0)
  [ "$bad" -eq 0 ] || fail "pre-notarization signature check failed"
}

sign_bundles() {
  local root="$1"
  local bundle_path
  while IFS= read -r -d '' bundle_path; do
    /usr/bin/codesign --force --options runtime --timestamp --sign "$APP_IDENTITY" --keychain "$KEYCHAIN" "$bundle_path"
    verify_signature "$bundle_path"
  done < <(find "$root" -depth -type d \( -name '*.framework' -o -name '*.bundle' -o -name '*.xpc' \) -print0)
}

umask 022
EXPANDED="$WORK_DIR/expanded"
/usr/sbin/pkgutil --expand-full "$UNSIGNED_PKG" "$EXPANDED"
PAYLOAD_ROOT="$EXPANDED/Payload"
[ -d "$PAYLOAD_ROOT" ] || fail "expanded Payload root missing"
[ -f "$EXPANDED/PackageInfo" ] || fail "expanded PackageInfo missing"
verify_package_info "$EXPANDED/PackageInfo"
EXPECTED_VERSION="$PKG_VERSION"

APP_DIR="$PAYLOAD_ROOT/Applications/Time Will Bill.app"
[ -d "$APP_DIR" ] || fail "app bundle missing from payload"
[ -x "$APP_DIR/Contents/MacOS/TimeWillBill" ] || fail "TimeWillBill launcher missing or not executable"
[ -x "$APP_DIR/Contents/MacOS/twb" ] || fail "twb program missing or not executable"
[ -f "$APP_DIR/Contents/Info.plist" ] || fail "Info.plist missing"
[ -f "$PAYLOAD_ROOT/Library/LaunchAgents/$PKG_IDENTIFIER.plist" ] || fail "LaunchAgent plist missing"
[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$APP_DIR/Contents/Info.plist")" = "$PKG_IDENTIFIER" ] || fail "bundle identifier mismatch"
ACTUAL_SHORT_VERSION="$(/usr/bin/plutil -extract CFBundleShortVersionString raw -o - "$APP_DIR/Contents/Info.plist")"
[ "$ACTUAL_SHORT_VERSION" = "$PKG_VERSION" ] || fail "bundle version mismatch: Info.plist=$ACTUAL_SHORT_VERSION PackageInfo=$PKG_VERSION"
BUNDLE_COUNT="$(find "$PAYLOAD_ROOT" -type d -name '*.app' -print | /usr/bin/wc -l | /usr/bin/tr -d ' ')"
[ "$BUNDLE_COUNT" = "1" ] || fail "expected exactly one app bundle in the payload, found $BUNDLE_COUNT"

ORIG_SCRIPTS="$EXPANDED/Scripts"
PRESERVED_SCRIPTS=""
if [ -d "$ORIG_SCRIPTS" ] && [ -n "$(find "$ORIG_SCRIPTS" -mindepth 1 -print -quit)" ]; then
  PRESERVED_SCRIPTS="$WORK_DIR/scripts"
  cp -Rp "$ORIG_SCRIPTS" "$PRESERVED_SCRIPTS"
fi

sign_macho_files "$PAYLOAD_ROOT"
sign_bundles "$PAYLOAD_ROOT"
/usr/bin/codesign --force --options runtime --timestamp --sign "$APP_IDENTITY" --keychain "$KEYCHAIN" "$APP_DIR"
verify_signature "$APP_DIR"
[ "$TOTAL_MACHO_SIGNED" -gt 0 ] || fail "no Mach-O files found to sign"

UNSIGNED_REPACKED="$WORK_DIR/$PKG_BASENAME-repacked.pkg"
pkgbuild_args=(--root "$PAYLOAD_ROOT" --ownership recommended --identifier "$PKG_IDENTIFIER" --version "$PKG_VERSION" --install-location "/")
if [ -n "$PRESERVED_SCRIPTS" ]; then
  pkgbuild_args+=(--scripts "$PRESERVED_SCRIPTS")
fi
/usr/bin/pkgbuild "${pkgbuild_args[@]}" "$UNSIGNED_REPACKED"

rm -rf "$SIGNED_DIR"
mkdir -p "$SIGNED_DIR"
if ! /usr/bin/productsign --sign "$INSTALLER_IDENTITY" --keychain "$KEYCHAIN" "$UNSIGNED_REPACKED" "$SIGNED_PKG" > "$WORK_DIR/productsign.log" 2>&1; then
  cat "$WORK_DIR/productsign.log" >&2
  fail "productsign failed"
fi
[ -f "$SIGNED_PKG" ] || fail "signed package was not created"

SIGNED_EXPANDED="$WORK_DIR/signed-expanded"
/usr/sbin/pkgutil --expand-full "$SIGNED_PKG" "$SIGNED_EXPANDED"
verify_package_info "$SIGNED_EXPANDED/PackageInfo"
[ "$PKG_VERSION" = "$EXPECTED_VERSION" ] || fail "signed package version changed"
SIGNED_APP="$SIGNED_EXPANDED/Payload/Applications/Time Will Bill.app"
[ -d "$SIGNED_APP" ] || fail "signed app bundle missing from payload"
[ -x "$SIGNED_APP/Contents/MacOS/TimeWillBill" ] || fail "signed TimeWillBill launcher missing"
[ -x "$SIGNED_APP/Contents/MacOS/twb" ] || fail "signed twb program missing"
if [ -n "$PRESERVED_SCRIPTS" ]; then
  [ -d "$SIGNED_EXPANDED/Scripts" ] || fail "package scripts missing from the signed package"
  diff -r "$PRESERVED_SCRIPTS" "$SIGNED_EXPANDED/Scripts" >/dev/null || fail "package scripts changed in the signed package"
fi
verify_macho_files "$SIGNED_EXPANDED/Payload"
verify_signature "$SIGNED_APP"
[ "$TOTAL_MACHO_VERIFIED" -eq "$TOTAL_MACHO_SIGNED" ] || fail "signed package holds $TOTAL_MACHO_VERIFIED Mach-O files, signed $TOTAL_MACHO_SIGNED"
printf 'Gate E OK: %s Mach-O files signed and verified\n' "$TOTAL_MACHO_VERIFIED"

creds=(--key "$API_KEY_P8" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER_ID")
submit_json=$(/usr/bin/xcrun notarytool submit "$SIGNED_PKG" "${creds[@]}" --output-format json) || fail "notarytool submit failed"
submission_id=$(printf '%s' "$submit_json" | jq -er '.id | select(test("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"))') || fail "invalid submission id"
printf 'Submission ID: %s\n' "$submission_id"
wait_rc=0
wait_json=$(/usr/bin/xcrun notarytool wait "$submission_id" "${creds[@]}" --timeout 120m --output-format json) || wait_rc=$?
status=$(printf '%s' "${wait_json:-}" | jq -r '.status // empty' 2>/dev/null || true)
if [ "$wait_rc" -ne 0 ] || [ -z "$status" ]; then
  info_json=$(/usr/bin/xcrun notarytool info "$submission_id" "${creds[@]}" --output-format json) || fail "notarytool info failed for submission $submission_id"
  status=$(printf '%s' "$info_json" | jq -er '.status') || fail "missing status for submission $submission_id"
fi
if [ "$status" = "Accepted" ]; then
  printf 'Notarization status: Accepted\n'
else
  /usr/bin/xcrun notarytool log "$submission_id" "${creds[@]}" || true
  fail "Notarization $status for submission $submission_id"
fi

/usr/bin/xcrun stapler staple "$SIGNED_PKG"
/usr/bin/xcrun stapler validate "$SIGNED_PKG"

set +e
PKG_SIG_OUTPUT="$(/usr/sbin/pkgutil --check-signature "$SIGNED_PKG" 2>&1)"
PKG_SIG_RC=$?
SPCTL_OUTPUT="$(/usr/sbin/spctl -a -vvv -t install "$SIGNED_PKG" 2>&1)"
SPCTL_RC=$?
set -e
[ "$PKG_SIG_RC" -eq 0 ] || fail "pkgutil --check-signature failed"
printf '%s' "$PKG_SIG_OUTPUT" | grep -F -- "$INSTALLER_IDENTITY" >/dev/null || fail "package signature missing the expected Installer identity"
[ "$SPCTL_RC" -eq 0 ] || fail "spctl install assessment failed"
printf '%s\n' "$SPCTL_OUTPUT"
printf '%s' "$SPCTL_OUTPUT" | grep -F -- "source=Notarized Developer ID" >/dev/null || fail "spctl source is not Notarized Developer ID"

FINAL_EXPANDED="$WORK_DIR/final-expanded"
/usr/sbin/pkgutil --expand-full "$SIGNED_PKG" "$FINAL_EXPANDED"
TOTAL_MACHO_VERIFIED=0
verify_macho_files "$FINAL_EXPANDED/Payload"
verify_signature "$FINAL_EXPANDED/Payload/Applications/Time Will Bill.app"
[ "$TOTAL_MACHO_VERIFIED" -eq "$TOTAL_MACHO_SIGNED" ] || fail "stapled package holds $TOTAL_MACHO_VERIFIED Mach-O files, signed $TOTAL_MACHO_SIGNED"

( cd "$SIGNED_DIR" && /usr/bin/shasum -a 256 "$PKG_BASENAME" > SHA256SUMS.txt )

printf 'SIGNED_PKG=%s\nVERSION=%s\nSIGNED_MACHO_COUNT=%s\nVERIFIED_MACHO_COUNT=%s\nSUBMISSION_ID=%s\nNOTARIZATION_STATUS=%s\n' \
  "$SIGNED_PKG" "$PKG_VERSION" "$TOTAL_MACHO_SIGNED" "$TOTAL_MACHO_VERIFIED" "$submission_id" "$status"
