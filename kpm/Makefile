# Build standalone fgetpriority.kpm against bmax121/KernelPatch headers.
#
# Usage:
#   make KP_DIR=/path/to/KernelPatch TARGET_COMPILE=aarch64-linux-gnu-
#   (or TARGET_COMPILE=aarch64-none-elf-)

ifneq ($(MAKECMDGOALS),clean)
ifndef KP_DIR
    $(error KP_DIR not set: point KP_DIR to a checkout of bmax121/KernelPatch)
endif
endif

TARGET_COMPILE ?= aarch64-linux-gnu-

CC    := $(TARGET_COMPILE)gcc
LD    := $(TARGET_COMPILE)ld
STRIP := $(TARGET_COMPILE)strip

INCLUDE_DIRS := \
	. \
	include \
	patch/include \
	linux/include \
	linux/arch/arm64/include \
	linux/tools/arch/arm64/include

INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-isystem $(KP_DIR)/kernel/$(dir))

CFLAGS := -O2 -std=gnu11 -Wall -Wextra -Werror \
	-ffreestanding -fno-builtin -fno-PIC \
	-fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables \
	-fno-tree-loop-distribute-patterns \
	-mno-outline-atomics -mgeneral-regs-only

ifdef KPM_VERSION
CFLAGS += -DFGP_KPM_VERSION=\"$(KPM_VERSION)\"
endif

TARGET := fgetpriority.kpm
OBJS   := fgp_kpm.o

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(LD) -r -o $@ $^
	$(STRIP) --strip-unneeded $@

%.o: %.c
	$(CC) $(CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

clean:
	rm -f $(TARGET) $(OBJS)
