KERNEL_ARGUMENTS ?= --trees 200
CI_TREES := $(if $(filter Darwin,$(shell uname)),40,60)

.PHONY: kernel lint-kernel test-kernel

lint: lint-kernel
test: test-kernel

lint-kernel:
	CARGO_BUILD_WARNINGS=deny cargo clippy --locked --test kernel

test-kernel:
	$(if $(and $(CI),$(filter Linux,$(shell uname))),sudo apt-get update -qq && sudo apt-get install -y -qq bindfs btrfs-progs fsverity mergerfs,@true)
	$(if $(CI),cargo --config 'target."cfg(all())".runner = "sudo"' test --locked --test kernel -- --trees $(CI_TREES) --thrown-away yes,@true)

kernel:
	docker run --detach --rm --name pathwhy-kernel --privileged --cgroupns private --cpus 4 --tmpfs /run --volume "$(CURDIR):/project" --volume pathwhy-target:/target --volume pathwhy-registry:/usr/local/cargo/registry --env CARGO_TARGET_DIR=/target --env CARGO_BUILD_JOBS=4 --workdir /project rust:1.100-trixie tests/kernel/run.sh
	docker exec pathwhy-kernel tests/kernel/run.sh $(KERNEL_ARGUMENTS); code=$$?; docker rm --force pathwhy-kernel; exit $$code
