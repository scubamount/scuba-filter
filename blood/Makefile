BLOOD ?= blood
PYTHON ?= python3

.PHONY: build rules check compare time clean

build:
	$(BLOOD) build -o ./scuba-filter-hook

# Writes rules.blood again after a change in hook.py or scuba_filter.py.
rules:
	$(PYTHON) rules.py

check:
	$(PYTHON) rules.py --check
	$(BLOOD) check
	$(BLOOD) lint

compare: build
	$(PYTHON) compare.py

time: build
	$(PYTHON) compare.py --time

clean:
	rm -f scuba-filter-hook
