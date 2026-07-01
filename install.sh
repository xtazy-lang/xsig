#!/bin/sh
# install.sh - Build and install xsig on Unix-like systems (macOS, Linux)

# Exit immediately if a command exits with a non-zero status
set -e

# 1. Check if cargo is installed
if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: cargo is not installed. Please install Rust and cargo first." >&2
    exit 1
fi

# 2. Build the binary in release mode
echo "Building xsig in release mode..."
cargo build --release

SRC_BIN="target/release/xsig"
DEST_DIR="/usr/local/bin"
DEST_BIN="$DEST_DIR/xsig"

# 3. Ensure target directory exists
if [ ! -d "$DEST_DIR" ]; then
    echo "Creating directory $DEST_DIR..."
    if [ -w "$(dirname "$DEST_DIR")" ]; then
        mkdir -p "$DEST_DIR"
    else
        echo "Requires administrator privileges to create $DEST_DIR"
        sudo mkdir -p "$DEST_DIR"
    fi
fi

# 4. Copy the binary to the destination
echo "Installing xsig to $DEST_BIN..."
if [ -w "$DEST_DIR" ]; then
    cp "$SRC_BIN" "$DEST_BIN"
else
    echo "Requires administrator privileges to install to $DEST_DIR"
    sudo cp "$SRC_BIN" "$DEST_BIN"
fi

# 5. Verify the installation
if [ -f "$DEST_BIN" ] && [ -x "$DEST_BIN" ]; then
    echo "--------------------------------------------------"
    echo "xsig installed successfully to: $DEST_BIN"
    echo "You can now run 'xsig' from your terminal."
    echo "--------------------------------------------------"
else
    echo "Error: Installation failed." >&2
    exit 1
fi
