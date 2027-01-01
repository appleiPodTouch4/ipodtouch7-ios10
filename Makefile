PYTHON ?= python3
.DEFAULT_GOAL := verify
.PHONY: inventory collect profiles verify rebuild desktop-check system-lab check-lab check-volume

inventory:
	$(PYTHON) tools/firmware.py

collect: inventory
	$(PYTHON) tools/rootfs.py collect

profiles:
	$(PYTHON) tools/compare.py
	$(PYTHON) tools/port.py
	$(PYTHON) tools/board_input.py
	$(PYTHON) tools/thermal_build.py
	$(PYTHON) tools/profile_archive.py
	$(PYTHON) tools/audio_build.py
	$(PYTHON) tools/camera_build.py
	$(PYTHON) tools/graphics.py
	$(PYTHON) tools/identity.py
	$(MAKE) drivers

verify:
	$(PYTHON) tools/port.py --check
	$(PYTHON) tools/board_input.py --check
	$(PYTHON) tools/thermal_build.py --check
	$(PYTHON) tools/profile_archive.py --check
	$(PYTHON) tools/audio_build.py --check
	$(PYTHON) tools/camera_build.py --check
	$(PYTHON) tools/graphics.py --check
	$(PYTHON) tools/identity.py --check
	$(MAKE) check-drivers
	$(PYTHON) -m unittest discover -s tests -v

desktop-check: verify
	$(PYTHON) tools/desktop_check.py

system-lab: desktop-check
	$(PYTHON) tools/system_lab.py create
	$(PYTHON) tools/profile_archive.py --audit-image
	$(PYTHON) tools/volume_features.py

check-lab: verify
	$(PYTHON) tools/system_lab.py check
	$(PYTHON) tools/profile_archive.py --audit-image --check

check-volume:
	$(PYTHON) tools/volume_features.py --check

rebuild: collect
	$(MAKE) profiles
	$(MAKE) verify

.PHONY: package check-package
package:
	PYTHON="$(PYTHON)" ./build-lab.sh

check-package:
	PYTHON="$(PYTHON)" ./build-lab.sh --check

.PHONY: drivers check-drivers collect-peripherals
collect-peripherals:
	$(PYTHON) tools/peripheral_source.py

drivers:
	$(PYTHON) tools/peripheral_build.py
	$(PYTHON) tools/board_build.py
	$(PYTHON) tools/audio_io.py
	$(PYTHON) tools/touch_build.py
	$(PYTHON) tools/driver_kit.py

check-drivers:
	$(PYTHON) tools/peripheral_build.py --check
	$(PYTHON) tools/board_build.py --check
	$(PYTHON) tools/audio_io.py --check
	$(PYTHON) tools/touch_build.py --check
	$(PYTHON) tools/driver_kit.py --check

.PHONY: readback-drivers check-driver-image
readback-drivers:
	$(PYTHON) tools/peripheral_readback.py

check-driver-image:
	$(PYTHON) tools/peripheral_readback.py --check
