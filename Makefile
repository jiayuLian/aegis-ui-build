# 只能跑在 macOS 上：需要 Xcode 的 iOS SDK（UIKit 头在 SDK 里，Linux 没有）
TARGET  := aegisdump.dylib
SRC     := aegisdump2.m
SDK     := $(shell xcrun --sdk iphoneos --show-sdk-path)
CC      := xcrun --sdk iphoneos clang

CFLAGS  := -arch arm64 -miphoneos-version-min=12.0 -isysroot $(SDK) \
           -fobjc-arc -O2 -Wall -Wno-unused-variable
LDFLAGS := -dynamiclib -arch arm64 -isysroot $(SDK) \
           -framework UIKit -framework Foundation \
           -Wl,-install_name,@executable_path/Frameworks/$(TARGET) \
           -Wl,-dead_strip

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<
	@echo "---"
	@ls -l $@
	@file $@

clean:
	rm -f $(TARGET)

.PHONY: all clean
