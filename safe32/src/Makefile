# safe32 - build du binaire vulnerable 32 bits
#
# Pre-requis : gcc-multilib (sudo apt install gcc-multilib)
#
# Protections :
#   -m32                  -> 32 bits
#   -fno-stack-protector  -> pas de canary
#   -no-pie               -> adresses fixes (comme Safe : PIE No)
#   -z noexecstack        -> NX active (impose le ROP / ret2system)

CC      = gcc
CFLAGS  = -m32 -fno-stack-protector -no-pie -z noexecstack
TARGET  = chall

all: $(TARGET)

$(TARGET): chall.c
	$(CC) $(CFLAGS) -o $(TARGET) chall.c
	@echo "---"
	@echo "Verification des protections :"
	-@checksec --file=$(TARGET) 2>/dev/null || true
	@echo "---"
	@echo "Verification de system@plt :"
	@objdump -d -j .plt $(TARGET) | grep -i system || echo "ATTENTION : system@plt introuvable"

clean:
	rm -f $(TARGET)

.PHONY: all clean
