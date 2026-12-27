# Build the controller binary using Docker's Debian image.
FROM --platform=${BUILDPLATFORM} golang:1.27 AS builder
ARG VERSION
ARG TARGETOS
ARG TARGETARCH
WORKDIR /workspace

# Copy the Go Modules manifests.
COPY go.mod go.mod
COPY go.sum go.sum

# Cache the Go Modules
RUN go mod download

# Copy the Go sources.
COPY cmd/controller/main.go cmd/controller/main.go
COPY api/ api/
COPY internal/ internal/

# Build the controller binary.
RUN CGO_ENABLED=0 GOFIPS140=latest GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -ldflags="-s -w -X main.VERSION=${VERSION}" -trimpath -a -o flux-scanner cmd/controller/main.go

# Run the controller binary using Google's Distroless image.
FROM gcr.io/distroless/static:nonroot
WORKDIR /

# Copy the license.
COPY LICENSE /licenses/LICENSE

# Copy the controller binary.
COPY --from=builder /workspace/flux-scanner .

# Run the controller as a non-root user.
USER 65532:65532
ENTRYPOINT ["/flux-scanner"]
