TARGET := flownecpv9
SOURCE := main.c
DEVELOPER_DIR ?= /Applications/Xcode.app/Contents/Developer
export DEVELOPER_DIR
IPHONEOS_CC := xcrun --sdk iphoneos clang
IPHONEOS_SDK := $(shell DEVELOPER_DIR=$(DEVELOPER_DIR) xcrun --sdk iphoneos --show-sdk-path)
CFLAGS := -arch arm64 -isysroot $(IPHONEOS_SDK) -miphoneos-version-min=26.0 -O2 -Wall -Wextra -Werror

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SOURCE)
	$(IPHONEOS_CC) $(CFLAGS) $< -o $@
	/usr/bin/codesign --force --sign - --identifier org.flownecp.poc $@

clean:
	rm -f $(TARGET)
