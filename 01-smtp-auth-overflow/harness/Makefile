# lwIP 2.2.1 SMTP AUTH-line overflow PoC harness.
#
# Builds the real, unmodified lwIP 2.2.1 source files we need
# (src/apps/smtp/smtp.c, the pbuf/mem/memp/def/init/sys core,
#  and the IPv4 address utilities) and links them against our
# POSIX-socket altcp shim and a small driver.
#
# Expects ./lwip-2.2.1/ to exist (run ../setup.sh first).

LWIP   := ./lwip-2.2.1
POC    := .

CC      ?= gcc
CFLAGS  ?= -O0 -g -Wall -Wno-unused-function -Wno-unused-variable \
           -Wno-unused-parameter -fno-stack-protector -no-pie
INCLUDES = -I$(POC)/include \
           -I$(LWIP)/src/include

DEFINES  = -DLWIP_NOASSERT

LWIP_SRC = \
    $(LWIP)/src/apps/smtp/smtp.c \
    $(LWIP)/src/core/pbuf.c \
    $(LWIP)/src/core/mem.c \
    $(LWIP)/src/core/memp.c \
    $(LWIP)/src/core/def.c \
    $(LWIP)/src/core/init.c \
    $(LWIP)/src/core/stats.c \
    $(LWIP)/src/core/sys.c \
    $(LWIP)/src/core/ipv4/ip4_addr.c

POC_SRC  = $(POC)/altcp_posix.c $(POC)/main.c

OBJ      = $(LWIP_SRC:.c=.o) $(POC_SRC:.c=.o)

all: victim

victim: $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) -Wl,--section-start=.pwn=0x500000

%.o: %.c
	$(CC) $(CFLAGS) $(INCLUDES) $(DEFINES) -c -o $@ $<

clean:
	rm -f $(OBJ) victim

distclean: clean
	rm -rf $(LWIP)

.PHONY: all clean distclean
