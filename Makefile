PROGRAMS := $(sort $(wildcard examples/*) $(wildcard usecases/*))

.PHONY: run-all test bench vet

run-all:
	@for d in $(PROGRAMS); do printf "\n==== %s\n" "$$d"; go run ./$$d || exit 1; done

test:
	go test ./...

bench:
	go test ./bench -run '^$$' -bench . -benchmem

vet:
	go vet ./...
