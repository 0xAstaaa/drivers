obj-m += rclick_ensure.o
obj-m += rclick_ensure_rs.o
rclick_ensure_rs-y := rclick_rs.o rclick_c_shim.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
