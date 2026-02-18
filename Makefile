ARTIFACT_NAME := punch-bus

build:
	@echo "Building ${ARTIFACT_NAME}..."
	@go build -o bin/${ARTIFACT_NAME} cmd/${ARTIFACT_NAME}/main.go

run:
	
	@go run cmd/${ARTIFACT_NAME}/main.go

tidy:
	@go mod tidy
