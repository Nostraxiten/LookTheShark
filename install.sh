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

# Termux (Android): no tshark, and pyshark/lxml will not build there.
# Core requirements only; Looktheshark runs in limited mode.
IS_TERMUX=0
case "${PREFIX:-}" in
    *com.termux*) IS_TERMUX=1 ;;
esac
if [ -n "${TERMUX_VERSION:-}" ]; then
    IS_TERMUX=1
fi

if [ "$IS_TERMUX" = "1" ]; then
    echo "Termux detected: installing the lightweight core (no pyshark/lxml)."
    echo "Limited mode: tshark is not available on Termux. Story, synthetic"
    echo "check, covert hunt, flags and the full-data Markdown still run."
    echo "tshark is recommended for better precision where it can be installed."
elif ! command -v tshark >/dev/null 2>&1; then
    echo "Warning: tshark not found in PATH. Looktheshark will run in limited"
    echo "mode; tshark (Wireshark) is recommended for better precision."
fi

"$PYTHON" -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

echo "Run Looktheshark to get started now."
echo "  source .venv/bin/activate"
echo "  python lookingtheshark.py"
if [ "$IS_TERMUX" != "1" ]; then
    echo "Optional full extras (pyshark, geoip): pip install -r requirements-full.txt"
fi
