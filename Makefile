DRIVERS := rclick_ensure exec_audit

.PHONY: all clean $(DRIVERS)

all:
	@for d in $(DRIVERS); do \
		echo "==> Building $$d"; \
		$(MAKE) -C $$d || exit 1; \
	done

clean:
	@for d in $(DRIVERS); do \
		echo "==> Cleaning $$d"; \
		$(MAKE) -C $$d clean || exit 1; \
	done
