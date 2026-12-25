.PHONY: kernel

KERNEL_ARGUMENTS ?= --trees 200

kernel:
	docker run --rm --privileged --cpus 4 --volume "$(CURDIR):/project" --volume pathwhy-target:/target --volume pathwhy-registry:/usr/local/cargo/registry --env CARGO_TARGET_DIR=/target --env CARGO_BUILD_JOBS=4 --workdir /project rust:1.100-trixie tests/kernel/run.sh $(KERNEL_ARGUMENTS)
