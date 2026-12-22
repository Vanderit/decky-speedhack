OUT_DIR := out
CC ?= gcc
CFLAGS := -O2 -Wall -Wextra -Werror

.PHONY: all clean

all: $(OUT_DIR)/libdecky_speedhack64.so $(OUT_DIR)/libdecky_speedhack32.so $(OUT_DIR)/decky_injector

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

$(OUT_DIR)/libdecky_speedhack64.so: src/speedhack.c src/speedhack_common.h | $(OUT_DIR)
	$(CC) $(CFLAGS) -shared -fPIC -fvisibility=hidden src/speedhack.c -o $@ -ldl -lpthread

$(OUT_DIR)/libdecky_speedhack32.so: src/speedhack.c src/speedhack_common.h | $(OUT_DIR)
	$(CC) -m32 -march=i686 $(CFLAGS) -shared -fPIC -fvisibility=hidden src/speedhack.c -o $@ -ldl -lpthread

$(OUT_DIR)/decky_injector: src/injector.c | $(OUT_DIR)
	$(CC) $(CFLAGS) src/injector.c -o $@ -ldl

clean:
	rm -rf $(OUT_DIR)
