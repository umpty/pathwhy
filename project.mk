KERNEL_ARGUMENTS ?= --trees 200
CI_TREES := $(if $(filter Darwin,$(shell uname)),450 --seed 8000000,150 --seed 8000000)

.PHONY: kernel lint-kernel test-kernel

lint: lint-kernel
test: test-kernel

lint-kernel:
	CARGO_BUILD_WARNINGS=deny cargo clippy --locked --test kernel

test-kernel:
	cargo bench || true
	$(if $(CI),cargo --config 'target."cfg(all())".runner = "sudo"' test --locked --test kernel -- --trees $(CI_TREES),@true)

kernel:
	docker run --rm --privileged --cpus 4 --volume "$(CURDIR):/project" --volume pathwhy-target:/target --volume pathwhy-registry:/usr/local/cargo/registry --env CARGO_TARGET_DIR=/target --env CARGO_BUILD_JOBS=4 --workdir /project rust:1.100-trixie tests/kernel/run.sh $(KERNEL_ARGUMENTS)
