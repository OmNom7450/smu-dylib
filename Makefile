# Сборка на macOS с установленным Xcode: make
SDK      := $(shell xcrun --sdk iphoneos --show-sdk-path)
MINVER   ?= 12.0
SRC      := $(wildcard src/*.m)
OUT      := build/SMULocalMock.dylib

all: $(OUT)

$(OUT): $(SRC) $(wildcard src/*.h)
	mkdir -p build
	xcrun --sdk iphoneos clang -arch arm64 -isysroot "$(SDK)" -miphoneos-version-min=$(MINVER) \
		-dynamiclib -fobjc-arc -O2 -Wall -Wno-deprecated-declarations \
		-install_name @rpath/SMULocalMock.dylib \
		-framework Foundation -framework Security -framework CFNetwork \
		$(SRC) -o $(OUT)
	codesign -f -s - $(OUT)

clean:
	rm -rf build
