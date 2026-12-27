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

# Get-AuthenticodeSignature only exists on Windows, so check the result with osslsigncode against the system roots
CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
if ! VERIFY_OUTPUT="$(osslsigncode verify -in "$FILE" -CAfile "$CA_BUNDLE" -TSA-CAfile "$CA_BUNDLE" 2>&1)"; then
	echo "$VERIFY_OUTPUT" >&2
	echo "Signature of $FILE is not valid" >&2
	exit 1
fi
SUBJECT="$(printf '%s\n' "$VERIFY_OUTPUT" | grep -m1 'Subject:' | sed 's/^[[:space:]]*Subject:[[:space:]]*//' || true)"
echo "Signed $FILE as ${SUBJECT:-unknown subject}"
