#!/usr/bin/env bash
# Signs a Windows binary with the Bitfocus code signing key in Google Cloud KMS, on a Linux runner.
# The setup-windows-codesign action must have run first, and BF_CODESIGN_ACCESS_TOKEN must be set.
#
# Usage: sign.sh <file> --description "<product name>" [--url <url>] [--force]
#
# Files that already carry a signature (ours or anyone else's) are skipped.
# Pass --force to sign them anyway, replacing the existing signature.
set -euo pipefail

FILE=""
DESCRIPTION=""
URL="https://bitfocus.io"
FORCE=""

while [ $# -gt 0 ]; do
	case "$1" in
	--description)
		DESCRIPTION="${2:?--description needs a value}"
		shift 2
		;;
	--url)
		URL="${2:?--url needs a value}"
		shift 2
		;;
	--force)
		FORCE=1
		shift
		;;
	--)
		shift
		FILE="${1:?missing file}"
		shift
		;;
	-*)
		echo "Unknown option $1" >&2
		exit 64
		;;
	*)
		if [ -n "$FILE" ]; then
			echo "Only one file can be signed at a time" >&2
			exit 64
		fi
		FILE="$1"
		shift
		;;
	esac
done

if [ -z "$FILE" ] || [ -z "$DESCRIPTION" ]; then
	echo "Usage: sign.sh <file> --description \"<product name>\" [--url <url>] [--force]" >&2
	exit 64
fi

for NAME in BF_CODESIGN_JAVA BF_CODESIGN_JSIGN_JAR BF_CODESIGN_CERT_FILE BF_CODESIGN_KMS_KEYRING BF_CODESIGN_KMS_KEY BF_CODESIGN_ACCESS_TOKEN; do
	if [ -z "${!NAME:-}" ]; then
		echo "$NAME variable is not set" >&2
		exit 1
	fi
done
if [ ! -f "$FILE" ] || [ -L "$FILE" ]; then
	echo "File to sign does not exist or is not a regular file: $FILE" >&2
	exit 1
fi

# Make sure the file name can never be read as an option
case "$FILE" in
-*) FILE="./$FILE" ;;
esac

SIG_TMP="$(mktemp -d)"
trap 'rm -rf "$SIG_TMP"' EXIT

EXTRA_ARGS=()
if osslsigncode extract-signature -in "$FILE" -out "$SIG_TMP/existing.sig" >/dev/null 2>&1; then
	if [ -z "$FORCE" ]; then
		echo "Skipping $FILE, it already has a signature"
		exit 0
	fi
	EXTRA_ARGS+=(--replace)
fi

"$BF_CODESIGN_JAVA" -jar "$BF_CODESIGN_JSIGN_JAR" \
	--storetype GOOGLECLOUD \
	--keystore "$BF_CODESIGN_KMS_KEYRING" \
	--storepass env:BF_CODESIGN_ACCESS_TOKEN \
	--alias "$BF_CODESIGN_KMS_KEY" \
	--certfile "$BF_CODESIGN_CERT_FILE" \
	--alg SHA-256 \
	--tsmode RFC3161 \
	--tsaurl 'http://timestamp.digicert.com,http://timestamp.sectigo.com' \
	--tsretries 3 \
	--tsretrywait 10 \
	--name "$DESCRIPTION" \
	--url "$URL" \
	"${EXTRA_ARGS[@]}" \
	"$FILE"

# Get-AuthenticodeSignature only exists on Windows, so check the result with osslsigncode against the system roots.
# The system bundle only has TLS roots, so add the code signing root that Windows trusts directly.
# Without it, OpenSSL follows the R46 cross-certificate to AAA Certificate Services, which is no longer in the bundle.
# Sectigo Public Code Signing Root R46, SHA-256 7E76260AE69A55D3F060B0FD18B2A8C01443C87B60791030C9FA0B0585101A38
CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
CODESIGN_ROOT="$(dirname "${BASH_SOURCE[0]}")/sectigo-public-code-signing-root-r46.pem"
cat "$CA_BUNDLE" "$CODESIGN_ROOT" >"$SIG_TMP/ca.pem"
if ! VERIFY_OUTPUT="$(osslsigncode verify -in "$FILE" -CAfile "$SIG_TMP/ca.pem" -TSA-CAfile "$CA_BUNDLE" 2>&1)"; then
	echo "$VERIFY_OUTPUT" >&2
	echo "Signature of $FILE is not valid" >&2
	exit 1
fi
SUBJECT="$(printf '%s\n' "$VERIFY_OUTPUT" | grep -m1 'Subject:' | sed 's/^[[:space:]]*Subject:[[:space:]]*//' || true)"
echo "Signed $FILE as ${SUBJECT:-unknown subject}"
