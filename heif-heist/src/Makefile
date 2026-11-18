# heif-heist - build du service vulnerable (heifd)
#
#   -fstack-protector-strong -D_FORTIFY_SOURCE=2  : durcissement realiste
#   -fno-pie -no-pie                              : win_postprocess a une
#                                                   adresse absolue stable
#   -Wl,-z,relro,-z,now                           : Full RELRO
#
# Le bug est un heap overflow dans le chemin alpha de l'overlay IOVL
# (src/overlay.c), reproduisant la faille libheif de HeifPixelImage::overlay().

CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -Wall -Wextra -Wno-unused-parameter
CFLAGS  += -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fno-pie
LDFLAGS += -no-pie -Wl,-z,relro,-z,now
TARGET  := heifd

SRC := mhif.c overlay.c decoder.c postprocess.c server.c main.c
OBJ := $(SRC:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(OBJ) $(LDFLAGS) -o $(TARGET)
	@echo "---"
	-@checksec --file=$(TARGET) 2>/dev/null || true

%.o: %.c
	$(CC) $(CFLAGS) -I. -c $< -o $@

clean:
	rm -f $(TARGET) $(OBJ)

.PHONY: all clean
