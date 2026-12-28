# Build the Trivy scanner binary using Docker's Debian image.
# The build context is the root of the repository:
# the scanner is built with the packages of the root module.
FROM --platform=${BUILDPLATFORM} golang:1.27 AS builder
ARG VERSION
ARG TARGETOS
ARG TARGETARCH
WORKDIR /workspace/scanners/trivy

# Copy the Go Modules manifests of the root module and of the scanner.
COPY go.mod go.sum /workspace/
COPY scanners/trivy/go.mod scanners/trivy/go.sum ./

# Cache the Go Modules
RUN go mod download

# Copy the Go sources.
COPY api/ /workspace/api/
COPY internal/ /workspace/internal/
COPY scanners/trivy/ ./

# Build the scanner binary.
RUN CGO_ENABLED=0 GOFIPS140=latest GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -ldflags="-s -w -X main.VERSION=${VERSION}" -trimpath -a -o /workspace/flux-scanner-trivy .

# Run the scanner binary using Google's Distroless image.
FROM gcr.io/distroless/static:nonroot
WORKDIR /

# Copy the license.
COPY LICENSE /licenses/LICENSE

# Copy the scanner binary. It has the same path in the image of every
# engine, so that one probe command works with any of them.
COPY --from=builder /workspace/flux-scanner-trivy /scanner

# Run the scanner as a non-root user.
USER 65532:65532
ENTRYPOINT ["/scanner"]
