#!/usr/bin/env bash

export DDK_ROOT=/opt/ddk
export CROSS_COMPILE=aarch64-linux-gnu-
export ARCH=arm64
export LLVM=1
export LLVM_IAS=1

MODULE_DIR=$PWD/../module
export KO_INSTALL_DIR=$MODULE_DIR/ko
rm -rf $KO_INSTALL_DIR &>/dev/null || true
mkdir -p $KO_INSTALL_DIR $MODULE_DIR/bin &>/dev/null || true

ORIGINAL_PATH=$PATH

KMI_CLANG=(
    android12-5.10:clang-r416183b
    android13-5.10:clang-r450784e
    android13-5.15:clang-r450784e
    android14-5.15:clang-r487747c
    android14-6.1:clang-r487747c
    android15-6.6:clang-r510928
    android16-6.12:clang-r536225
    android17-6.18:clang-r596125
)

set -e

for pair in "${KMI_CLANG[@]}"
do
    export KMI=${pair%:*}
    export KDIR=$DDK_ROOT/kdir/$KMI
    export CLANG_PATH=$DDK_ROOT/clang/${pair#*:}/bin
    export PATH=$CLANG_PATH:$ORIGINAL_PATH

    make -f Makefile.ddk clean
    make -f Makefile.ddk modules
    cp fgetpriority.ko ${KO_INSTALL_DIR}/${KMI}_arm64_fgetpriority.ko
    make -f Makefile.ddk clean
done

# Build freestanding ARM64 fgpctl using the last configured DDK clang
clang --target=aarch64-linux-gnu -fuse-ld=lld -ffreestanding -nostdlib -static -Os \
    -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
    -fno-unwind-tables -Wl,--build-id=none -o "$MODULE_DIR/bin/fgpctl" ../tools/fgpctl.c
llvm-strip -s "$MODULE_DIR/bin/fgpctl"
chmod 0755 "$MODULE_DIR/bin/fgpctl" "$MODULE_DIR/scripts/"*.sh "$MODULE_DIR/"*.sh

cd $MODULE_DIR

VERSION=$(grep version= module.prop | cut -f2 -d=)

rm -f fgetpriority*.zip
zip -r fgetpriority_$VERSION.zip *
