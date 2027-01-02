# Copyright 2026 Stefan Prodan.
# SPDX-License-Identifier: AGPL-3.0

# Makefile for building, testing, and deploying the Flux Scanner controller.

# Controller image for local builds and deployment.
IMG ?= flux-scanner:devel
FLUX_SCANNER_DEV_VERSION?=0.0.0-devel
ENVTEST_K8S_VERSION = 1.37.0
GO_TEST_ARGS ?=
STORAGE_PATH ?= $(LOCALBIN)/artifacts
STATE_PATH ?= $(LOCALBIN)/state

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
CHART_DIR = charts/flux-scanner

.PHONY: generate
generate: controller-gen helm-values-schema-json helm-docs ## Generate deep copies, CRDs, RBAC and chart files.
	$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="$(GENERATE_PATHS)"
	$(CONTROLLER_GEN) rbac:roleName=manager-role crd paths="$(GENERATE_PATHS)" output:crd:artifacts:config=config/crd/bases
	mkdir -p $(CHART_DIR)/crds
	cp config/crd/bases/fluxcd.controlplane.io_*.yaml $(CHART_DIR)/crds/
	$(HELM_VALUES_SCHEMA_JSON) -f $(CHART_DIR)/values.yaml -o $(CHART_DIR)/values.schema.json \
		--draft 2019 --use-helm-docs --schema-root.additional-properties=false
	$(HELM_DOCS) --chart-search-root=$(CHART_DIR) --template-files=helmdocs.gotmpl

.PHONY: chart-lint
chart-lint: helm flux-schema ## Lint and validate the Helm chart for both engines.
	go mod download $(FLUX_SCHEMA_MODULE)@$(FLUX_SCHEMA_VERSION)
	@set -e; \
	catalog="$$(go env GOMODCACHE)/$(FLUX_SCHEMA_MODULE)@$(FLUX_SCHEMA_VERSION)/catalog/latest"; \
	validate() { \
		$(HELM) template flux-scanner $(CHART_DIR) --include-crds --kube-version 1.35.0 "$$@" | \
			$(FLUX_SCHEMA) validate --schema-location "$$catalog" --skip-missing-schemas --verbose; \
	}; \
	for engine in grype trivy; do \
		$(HELM) lint $(CHART_DIR) --kube-version 1.35.0 --set engine=$$engine; \
		validate --set engine=$$engine; \
		validate --set engine=$$engine --set uploadTLS.enabled=true,podMonitor.create=true; \
	done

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
test: tidy generate fmt vet envtest helm download-crd-deps ## Run all unit tests.
	HELM="$(HELM)" KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test ./... -race $(GO_TEST_ARGS) -coverprofile cover.out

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
	CGO_ENABLED=0 GOFIPS140=latest go run ./cmd/controller/main.go --storage-path="$(STORAGE_PATH)" --state-path="$(STATE_PATH)" --enable-leader-election=false --scanner-image=$(SCANNER_IMG) $(if $(UPLOAD_ADV_ADDR),--upload-adv-addr=$(UPLOAD_ADV_ADDR))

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

# The scanner engine to deploy, grype or trivy. There is no default.
SCANNER ?=
SCANNER_IMG ?= flux-scanner-$(SCANNER):devel
SCANNER_CRDS = $(wildcard config/crd/bases/fluxcd.controlplane.io_*.yaml)

# Helm acts on the context that KUBECTL selects, such as with KUBECTL="kubectl --context=<name>".
KUBE_CONTEXT = $(shell $(KUBECTL) config view --minify -o jsonpath='{.current-context}')

# A colon before the last slash belongs to the registry, not the tag.
image-tag = $(if $(findstring :,$(notdir $(1))),$(lastword $(subst :, ,$(1))),latest)
image-repository = $(patsubst %:$(call image-tag,$(1)),%,$(1))

.PHONY: require-scanner
require-scanner:
	@if [ "$(SCANNER)" != "grype" ] && [ "$(SCANNER)" != "trivy" ]; then \
		echo "SCANNER must be set to the scanner engine: 'make $(firstword $(MAKECMDGOALS)) SCANNER=grype' or 'make $(firstword $(MAKECMDGOALS)) SCANNER=trivy'" >&2; \
		exit 1; \
	fi

.PHONY: install
install: generate ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	$(KUBECTL) apply --server-side $(addprefix -f ,$(SCANNER_CRDS))

.PHONY: uninstall
uninstall: generate ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config.
	$(KUBECTL) delete --ignore-not-found=$(ignore-not-found) $(addprefix -f ,$(SCANNER_CRDS))

.PHONY: deploy
deploy: require-scanner helm install ## Deploy flux-scanner with SCANNER=grype or SCANNER=trivy to the K8s cluster specified in ~/.kube/config.
	$(HELM) upgrade --install flux-scanner $(CHART_DIR) --kube-context "$(KUBE_CONTEXT)" --namespace flux-system --skip-crds \
		--set-string engine="$(SCANNER)" \
		--set-string image.repository="$(call image-repository,$(IMG))",image.tag="$(call image-tag,$(IMG))" \
		--set-string scanner.image.repository="$(call image-repository,$(SCANNER_IMG))",scanner.image.tag="$(call image-tag,$(SCANNER_IMG))"
	$(KUBECTL) -n flux-system rollout restart deployment/flux-scanner

.PHONY: undeploy
undeploy: helm ## Uninstall the flux-scanner release from the K8s cluster specified in ~/.kube/config.
	$(HELM) uninstall flux-scanner --kube-context "$(KUBE_CONTEXT)" --namespace flux-system --ignore-not-found=$(ignore-not-found)

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p $(LOCALBIN)

## Tool Binaries
KUBECTL ?= kubectl
HELM ?= $(LOCALBIN)/helm-$(HELM_VERSION)
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen-$(CONTROLLER_TOOLS_VERSION)
ENVTEST ?= $(LOCALBIN)/setup-envtest-$(ENVTEST_VERSION)
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint-$(GOLANGCI_LINT_VERSION)
HELM_VALUES_SCHEMA_JSON ?= $(LOCALBIN)/helm-values-schema-json-$(HELM_VALUES_SCHEMA_JSON_VERSION)
HELM_DOCS ?= $(LOCALBIN)/helm-docs-$(HELM_DOCS_VERSION)
FLUX_SCHEMA ?= $(LOCALBIN)/flux-schema-$(FLUX_SCHEMA_VERSION)

## Tool Versions
HELM_VERSION ?= v4.3.3
CONTROLLER_TOOLS_VERSION ?= v0.23.0
ENVTEST_VERSION ?= $(shell go list -m -f "{{ .Version }}" sigs.k8s.io/controller-runtime | awk -F'[v.]' '{printf "release-%d.%d", $$2, $$3}')
GOLANGCI_LINT_VERSION ?= v2.16.0
HELM_VALUES_SCHEMA_JSON_VERSION ?= v2.6.1
HELM_DOCS_VERSION ?= v1.16.1
FLUX_SCHEMA_VERSION ?= v0.18.1
FLUX_SCHEMA_MODULE = github.com/fluxcd/flux-schema

.PHONY: helm
helm: $(HELM) ## Download Helm locally if necessary.
$(HELM): | $(LOCALBIN)
	$(call go-install-tool,$(HELM),helm.sh/helm/v4/cmd/helm,$(HELM_VERSION))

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

.PHONY: helm-values-schema-json
helm-values-schema-json: $(HELM_VALUES_SCHEMA_JSON) ## Download helm-values-schema-json locally if necessary.
$(HELM_VALUES_SCHEMA_JSON): | $(LOCALBIN)
	$(call go-install-tool,$(HELM_VALUES_SCHEMA_JSON),github.com/losisin/helm-values-schema-json/v2,$(HELM_VALUES_SCHEMA_JSON_VERSION))

.PHONY: helm-docs
helm-docs: $(HELM_DOCS) ## Download helm-docs locally if necessary.
$(HELM_DOCS): | $(LOCALBIN)
	$(call go-install-tool,$(HELM_DOCS),github.com/norwoodj/helm-docs/cmd/helm-docs,$(HELM_DOCS_VERSION))

.PHONY: flux-schema
flux-schema: $(FLUX_SCHEMA) ## Download flux-schema locally if necessary.
$(FLUX_SCHEMA): | $(LOCALBIN)
	$(call go-install-tool,$(FLUX_SCHEMA),$(FLUX_SCHEMA_MODULE)/cmd/flux-schema,$(FLUX_SCHEMA_VERSION))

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
