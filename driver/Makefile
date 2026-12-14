MODULE_NAME := agentlens

ifneq ($(KERNELRELEASE),)

obj-m += $(MODULE_NAME).o
$(MODULE_NAME)-y := \
	agentlens_main.o \
	agentlens_ring.o \
	agentlens_event.o \
	agentlens_context.o \
	agentlens_filter.o \
	agentlens_probes.o

ccflags-y += -I$(src) -I$(src)/include

else

KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build
PWD := $(shell pwd)

.PHONY: all clean

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

endif
