#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

PYTHON=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
        PYTHON="$candidate"
        break
    fi
done

if [ -z "$PYTHON" ]; then
    echo "Python 3 not found. Install Python 3.8 or higher and run this again."
    exit 1
fi

if ! command -v tshark >/dev/null 2>&1; then
    echo "Warning: tshark not found in PATH. Install Wireshark/tshark before analyzing captures."
fi

"$PYTHON" -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

echo "Run Looktheshark to get started now."
echo "  source .venv/bin/activate"
echo "  python lookingtheshark.py"
