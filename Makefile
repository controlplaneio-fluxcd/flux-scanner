# Copyright 2026 Stefan Prodan.
# SPDX-License-Identifier: AGPL-3.0

# Makefile for building, testing, and deploying the Flux Scanner controller.

# Controller image for local builds and deployment.
IMG ?= flux-scanner:devel
FLUX_SCANNER_DEV_VERSION?=0.0.0-devel
ENVTEST_K8S_VERSION = 1.37.0
GO_TEST_ARGS ?=
STORAGE_PATH ?= $(LOCALBIN)/artifacts
VEX_PATH ?= $(LOCALBIN)/vex
HISTORY_PATH ?= $(LOCALBIN)/history

# Name of the local kind cluster the images are loaded into.
KIND_CLUSTER ?=

# Get the currently used golang install path
# (in GOPATH/bin, unless GOBIN is set).
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

# Delete the target of a recipe that fails, so that a partial download is not kept.
.DELETE_ON_ERROR:

# The repository holds a Go module per scanner next to the root module. The
# Go targets above the scanner sections are for the root module alone. The
# targets of a scanner are in a section of their own below and run tidy,
# fmt and vet for their module. Only 'all' runs all three.

.PHONY: all
all: test lint build ## Run all build and test targets.

##@ Development

# controller-gen walks into nested Go modules when given './...', unlike the
# go command, so the paths name the directories of the root module.
GENERATE_PATHS = ./api/...;./cmd/...;./internal/...

.PHONY: generate
generate: controller-gen ## Generate deep copies, CRDs and RBAC from API types.
	$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="$(GENERATE_PATHS)"
	$(CONTROLLER_GEN) rbac:roleName=manager-role crd paths="$(GENERATE_PATHS)" output:crd:artifacts:config=config/crd/bases

.PHONY: fix
fix: ## Run go fix against code until it makes no changes.
	@while :; do \
		before=$$(git diff --no-ext-diff --no-color HEAD -- '*.go' | cksum); \
		go fix ./...; \
		after=$$(git diff --no-ext-diff --no-color HEAD -- '*.go' | cksum); \
		if [ "$$before" = "$$after" ]; then break; fi; \
	done

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: tidy
tidy: ## Run go mod tidy.
	go mod tidy

.PHONY: test
test: tidy generate fmt vet envtest kustomize download-crd-deps ## Run all unit tests.
	KUSTOMIZE="$(KUSTOMIZE)" KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test ./... -race $(GO_TEST_ARGS) -coverprofile cover.out

.PHONY: lint
lint: fix golangci-lint ## Run go fix and golangci linters.
	$(GOLANGCI_LINT) run

##@ Build

.PHONY: build
build: generate fmt vet ## Build the flux-scanner binary.
	CGO_ENABLED=0 GOFIPS140=latest go build -ldflags="-s -w -X main.VERSION=$(FLUX_SCANNER_DEV_VERSION)" -o ./bin/flux-scanner ./cmd/controller/

# UPLOAD_ADV_ADDR is the address, as host:port, at which the SBOM Jobs of
# the cluster reach the upload endpoint of a controller that 'make run'
# starts on this machine: an address of this machine that the pods can
# connect to, with the port of --upload-addr, which is 9292. Without it the
# controller tells its Jobs to upload to the flux-scanner Service of the
# cluster, which does not lead to this machine.
UPLOAD_ADV_ADDR ?=

.PHONY: run
run: require-scanner generate fmt vet ## Run the flux-scanner controller locally, with SCANNER=grype or SCANNER=trivy for the image of the SBOM Jobs and UPLOAD_ADV_ADDR=<host>:9292 for the address of this machine that the pods of the cluster upload to.
	mkdir -p "$(STORAGE_PATH)"
	CGO_ENABLED=0 GOFIPS140=latest go run ./cmd/controller/main.go --storage-path="$(STORAGE_PATH)" --vex-path="$(VEX_PATH)" --history-path="$(HISTORY_PATH)" --enable-leader-election=false --scanner-image=$(SCANNER_IMG) $(if $(UPLOAD_ADV_ADDR),--upload-adv-addr=$(UPLOAD_ADV_ADDR))

.PHONY: docker-build
docker-build: ## Build flux-scanner docker image.
	$(CONTAINER_TOOL) build -t ${IMG} --build-arg VERSION=$(FLUX_SCANNER_DEV_VERSION) .

.PHONY: require-kind-cluster
require-kind-cluster:
	$(if $(strip $(KIND_CLUSTER)),,$(error KIND_CLUSTER is required: make kind-load KIND_CLUSTER=<name>))

.PHONY: kind-load
kind-load: require-kind-cluster docker-build grype-docker-build trivy-docker-build ## Build and load the controller and both scanner images into KIND_CLUSTER=<name> (required).
	kind load docker-image ${IMG} --name $(KIND_CLUSTER)
	kind load docker-image ${GRYPE_IMG} --name $(KIND_CLUSTER)
	kind load docker-image ${TRIVY_IMG} --name $(KIND_CLUSTER)

##@ Grype scanner

# The Grype scanner is a Go module of its own, built with the packages of
# the root module. The targets of the root module do not touch it, so the
# CI job of the controller does not download or vet what Grype depends on.
GRYPE_DIR = scanners/grype
GRYPE_IMG ?= flux-scanner-grype:devel

all: grype-test grype-lint grype-build

.PHONY: grype-tidy
grype-tidy: ## Run go mod tidy in the Grype scanner module.
	cd $(GRYPE_DIR) && go mod tidy

.PHONY: grype-fmt
grype-fmt: ## Run go fmt against the Grype scanner.
	cd $(GRYPE_DIR) && go fmt ./...

.PHONY: grype-vet
grype-vet: ## Run go vet against the Grype scanner.
	cd $(GRYPE_DIR) && go vet ./...

.PHONY: grype-fix
grype-fix: ## Run go fix against the Grype scanner until it makes no changes.
	@while :; do \
		before=$$(git diff --no-ext-diff --no-color HEAD -- '$(GRYPE_DIR)/*.go' | cksum); \
		(cd $(GRYPE_DIR) && go fix ./...); \
		after=$$(git diff --no-ext-diff --no-color HEAD -- '$(GRYPE_DIR)/*.go' | cksum); \
		if [ "$$before" = "$$after" ]; then break; fi; \
	done

.PHONY: grype-test
grype-test: grype-tidy grype-fmt grype-vet ## Run the tests of the Grype scanner.
	cd $(GRYPE_DIR) && go test ./... -race $(GO_TEST_ARGS) -coverprofile cover.out

.PHONY: grype-lint
grype-lint: grype-fix golangci-lint ## Run go fix and golangci linters against the Grype scanner.
	cd $(GRYPE_DIR) && $(GOLANGCI_LINT) run --config $(CURDIR)/.golangci.yml

.PHONY: grype-build
grype-build: grype-fmt grype-vet ## Build the flux-scanner-grype binary.
	cd $(GRYPE_DIR) && CGO_ENABLED=0 GOFIPS140=latest go build -ldflags="-s -w -X main.VERSION=$(FLUX_SCANNER_DEV_VERSION)" -o $(CURDIR)/bin/flux-scanner-grype .

.PHONY: grype-docker-build
grype-docker-build: ## Build the flux-scanner-grype docker image.
	$(CONTAINER_TOOL) build -t ${GRYPE_IMG} --build-arg VERSION=$(FLUX_SCANNER_DEV_VERSION) -f $(GRYPE_DIR)/Dockerfile .

##@ Trivy scanner

# The Trivy scanner is a Go module of its own, built with the packages of
# the root module. The targets of the root module do not touch it, so the
# CI job of the controller does not download or vet what Trivy depends on.
TRIVY_DIR = scanners/trivy
TRIVY_IMG ?= flux-scanner-trivy:devel

all: trivy-test trivy-lint trivy-build

.PHONY: trivy-tidy
trivy-tidy: ## Run go mod tidy in the Trivy scanner module.
	cd $(TRIVY_DIR) && go mod tidy

.PHONY: trivy-fmt
trivy-fmt: ## Run go fmt against the Trivy scanner.
	cd $(TRIVY_DIR) && go fmt ./...

.PHONY: trivy-vet
trivy-vet: ## Run go vet against the Trivy scanner.
	cd $(TRIVY_DIR) && go vet ./...

.PHONY: trivy-fix
trivy-fix: ## Run go fix against the Trivy scanner until it makes no changes.
	@while :; do \
		before=$$(git diff --no-ext-diff --no-color HEAD -- '$(TRIVY_DIR)/*.go' | cksum); \
		(cd $(TRIVY_DIR) && go fix ./...); \
		after=$$(git diff --no-ext-diff --no-color HEAD -- '$(TRIVY_DIR)/*.go' | cksum); \
		if [ "$$before" = "$$after" ]; then break; fi; \
	done

.PHONY: trivy-test
trivy-test: trivy-tidy trivy-fmt trivy-vet ## Run the tests of the Trivy scanner.
	cd $(TRIVY_DIR) && go test ./... -race $(GO_TEST_ARGS) -coverprofile cover.out

.PHONY: trivy-lint
trivy-lint: trivy-fix golangci-lint ## Run go fix and golangci linters against the Trivy scanner.
	cd $(TRIVY_DIR) && $(GOLANGCI_LINT) run --config $(CURDIR)/.golangci.yml

.PHONY: trivy-build
trivy-build: trivy-fmt trivy-vet ## Build the flux-scanner-trivy binary.
	cd $(TRIVY_DIR) && CGO_ENABLED=0 GOFIPS140=latest go build -ldflags="-s -w -X main.VERSION=$(FLUX_SCANNER_DEV_VERSION)" -o $(CURDIR)/bin/flux-scanner-trivy .

.PHONY: trivy-docker-build
trivy-docker-build: ## Build the flux-scanner-trivy docker image.
	$(CONTAINER_TOOL) build -t ${TRIVY_IMG} --build-arg VERSION=$(FLUX_SCANNER_DEV_VERSION) -f $(TRIVY_DIR)/Dockerfile .

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

# The scanner engine to deploy, grype or trivy. There is no default:
# the install has one overlay per engine under config/install.
SCANNER ?=
SCANNER_IMG ?= flux-scanner-$(SCANNER):devel

.PHONY: require-scanner
require-scanner:
	@if [ "$(SCANNER)" != "grype" ] && [ "$(SCANNER)" != "trivy" ]; then \
		echo "SCANNER must be set to the scanner engine: 'make $(firstword $(MAKECMDGOALS)) SCANNER=grype' or 'make $(firstword $(MAKECMDGOALS)) SCANNER=trivy'" >&2; \
		exit 1; \
	fi

.PHONY: install
install: generate kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) apply -f -

.PHONY: uninstall
uninstall: generate kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

# Build a scratch copy of an overlay with the given controller and scanner
# images. The copy needs the same relative path to the default base.
define render-install
(cd "$(1)" && "$(KUSTOMIZE)" edit set image \
	"flux-scanner=$(2)" "scanner.invalid/flux-scanner-engine=$(3)" && \
	"$(KUSTOMIZE)" build .)
endef

.PHONY: build-manifests
build-manifests: kustomize ## Package both engines' install manifests and components in bin/manifests with VERSION=<version>.
	@test -n "$$VERSION" || { echo "VERSION is required: make build-manifests VERSION=<version>" >&2; exit 1; }
	@tmp=$$(mktemp -d /tmp/flux-scanner-manifests.XXXXXX); \
	trap 'rm -rf "$$tmp"' EXIT; \
	cp -R config "$$tmp/"; \
	image=ghcr.io/controlplaneio-fluxcd/flux-scanner; \
	for engine in grype trivy; do \
		mkdir -p "$$tmp/manifests/$$engine"; \
		$(call render-install,$$tmp/config/install/$$engine,$$image:$$VERSION,$$image-$$engine:$$VERSION) > "$$tmp/manifests/$$engine/install.yaml"; \
	done; \
	cp -R "$$tmp/config/components" "$$tmp/manifests/"; \
	rm -rf "$(LOCALBIN)/manifests"; \
	mv "$$tmp/manifests" "$(LOCALBIN)/manifests"

.PHONY: deploy
deploy: require-scanner generate kustomize ## Deploy flux-scanner with SCANNER=grype or SCANNER=trivy to the K8s cluster specified in ~/.kube/config.
	rm -rf config/dev && mkdir -p config/dev && cp -R config/install/$(SCANNER) config/dev/
	$(call render-install,config/dev/$(SCANNER),$(IMG),$(SCANNER_IMG)) | $(KUBECTL) apply -f -
	rm -rf config/dev
	$(KUBECTL) -n flux-system rollout restart deployment/flux-scanner

.PHONY: undeploy
undeploy: require-scanner kustomize ## Delete flux-scanner with SCANNER=grype or SCANNER=trivy from the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/install/$(SCANNER) | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p $(LOCALBIN)

## Tool Binaries
KUBECTL ?= kubectl
KUSTOMIZE ?= $(LOCALBIN)/kustomize-$(KUSTOMIZE_VERSION)
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen-$(CONTROLLER_TOOLS_VERSION)
ENVTEST ?= $(LOCALBIN)/setup-envtest-$(ENVTEST_VERSION)
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint-$(GOLANGCI_LINT_VERSION)

## Tool Versions
KUSTOMIZE_VERSION ?= v5.8.2
CONTROLLER_TOOLS_VERSION ?= v0.23.0
ENVTEST_VERSION ?= $(shell go list -m -f "{{ .Version }}" sigs.k8s.io/controller-runtime | awk -F'[v.]' '{printf "release-%d.%d", $$2, $$3}')
GOLANGCI_LINT_VERSION ?= v2.16.0

.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))

## CRDs of source-controller, downloaded for the tests at the version
## of the source-controller API in go.mod.
SOURCE_VER ?= $(shell go list -m -f "{{ .Version }}" github.com/fluxcd/source-controller/api)
# Pseudo-versions are not valid git refs, so resolve the commit hash suffix
# for the raw GitHub URLs. Release tags are used as-is.
SOURCE_REF ?= $(shell echo $(SOURCE_VER) | sed -E 's/.*-([0-9a-f]{12})$$/\1/')
SOURCE_CRD_VER = $(LOCALBIN)/.src-crd-$(SOURCE_VER)
EA_CRD ?= config/crd/bases/externalartifacts.yaml
SOURCE_CRDS = $(addprefix config/crd/bases/,gitrepositories.yaml ocirepositories.yaml buckets.yaml)

# Record the version of the source-controller CRDs, so that
# a change of the version in go.mod downloads them again.
$(SOURCE_CRD_VER): | $(LOCALBIN)
	rm -f $(LOCALBIN)/.src-crd-*
	touch $(SOURCE_CRD_VER)

$(EA_CRD): $(SOURCE_CRD_VER)
	curl -sSfL https://raw.githubusercontent.com/fluxcd/source-controller/$(SOURCE_REF)/config/crd/bases/source.toolkit.fluxcd.io_externalartifacts.yaml -o $(EA_CRD)

$(SOURCE_CRDS): $(SOURCE_CRD_VER)
	curl -sSfL https://raw.githubusercontent.com/fluxcd/source-controller/$(SOURCE_REF)/config/crd/bases/source.toolkit.fluxcd.io_$(@F) -o $@

.PHONY: download-crd-deps
download-crd-deps: $(EA_CRD) $(SOURCE_CRDS) ## Download the CRDs the controller tests depend on.

.PHONY: cleanup-crd-deps
cleanup-crd-deps: ## Delete the downloaded CRDs.
	rm -f $(EA_CRD) $(SOURCE_CRDS) $(LOCALBIN)/.src-crd-*

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary (ideally with version)
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f $(1) ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
GOBIN=$(LOCALBIN) go install $${package} ;\
mv "$$(echo "$(1)" | sed "s/-$(3)$$//")" $(1) ;\
}
endef

##@ General

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)
