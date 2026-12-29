BINARY := bin/wiredns
CMD := ./cmd/wiredns
CONFIG := configs/wiredns.yaml

.PHONY: build test test-race test-coverage vet fmt security bench tui run simulate clean

build:
	@mkdir -p bin
	go build -o $(BINARY) $(CMD)

test:
	go test -v ./...

test-race:
	go test -race ./...

test-coverage:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

vet:
	go vet ./...

fmt:
	gofmt -w .

security:
	gosec ./...

bench:
	go test -run '^$$' -bench=. -benchmem -count=5 ./...

tui: build
	./$(BINARY) tui --config $(CONFIG)

run: build
	./$(BINARY) serve --config $(CONFIG)

simulate: build
	./$(BINARY) simulate --config $(CONFIG)

clean:
	rm -rf bin/ coverage.out *.tmp
