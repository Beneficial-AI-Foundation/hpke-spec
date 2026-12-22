#/bin/bash

set -e

clean=0
test=0
while [ $# -gt 0 ]; do
    case "$1" in
        -c) clean=1 ;;
        -c) test=1 ;;
    esac
    shift
done

# Clean
if [ "$clean" = 1 ]; then
    cargo clean
fi

# Build
cargo build --tests

# Test
if [ "$test" = 1 ]; then
    cargo test
fi

# Typecheck and extract
cargo hacspec -e fst --dir fstar -o hacspec_cryptolib hacspec_cryptolib
cargo hacspec -e fst --dir fstar -o aead hpke_aead
cargo hacspec -e fst --dir fstar -o hpke_errors hpke_errors
cargo hacspec -e fst --dir fstar -o kdf hpke_kdf
cargo hacspec -e fst --dir fstar -o kem hpke_kem
cargo hacspec -e fst --dir fstar -o hpke hpke
