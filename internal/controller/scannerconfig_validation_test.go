// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"fmt"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

func TestScannerConfig_DatabaseMirrors(t *testing.T) {
	g := NewWithT(t)
	for _, uri := range []string{"https://mirror.example/v6/latest.json", "http://[::1]:8080/db"} {
		cfg := scanner.Config{}
		db := fluxcdv1.DatabaseConfig{Grype: &fluxcdv1.GrypeDatabaseConfig{URL: uri}}
		g.Expect(databaseMirrors(&cfg, db, "grype")).To(Succeed())
		g.Expect(cfg.Grype.URL).To(Equal(uri))
		g.Expect(databaseMirrors(&cfg, db, "trivy")).NotTo(Succeed())
	}
	for _, uri := range []string{"ftp://host", "https://:443", "https://host:port", "http://host/%zz",
		"https://host:65536", "https://host:80:80", "https://[not-an-address]:80",
		"https://user@host", "https://user:pass@host", "https://host?", "https://host/#", "https://host/path with space"} {
		db := fluxcdv1.DatabaseConfig{Grype: &fluxcdv1.GrypeDatabaseConfig{URL: uri}}
		g.Expect(databaseMirrors(&scanner.Config{}, db, "grype")).NotTo(Succeed(), uri)
	}
	vuln := []string{"mirror.example:5000/db:2", "ghcr.io/aquasecurity/trivy-db:2"}
	java := []string{"mirror.example/trivy-java-db:1"}
	db := fluxcdv1.DatabaseConfig{Trivy: &fluxcdv1.TrivyDatabaseConfig{Repositories: vuln, JavaRepositories: java}}
	cfg := scanner.Config{}
	g.Expect(databaseMirrors(&cfg, db, "trivy")).To(Succeed())
	g.Expect(cfg.Trivy).To(Equal(&scanner.TrivyConfig{Repositories: vuln, JavaRepositories: java}))
	g.Expect(databaseMirrors(&cfg, db, "grype")).NotTo(Succeed())
	for _, ref := range []string{"repo", "mirror.example:5000/db", "repo:tag@" + testDigest("1234"), "https://mirror.example/db:2"} {
		for _, section := range []*fluxcdv1.TrivyDatabaseConfig{{Repositories: []string{ref}}, {JavaRepositories: []string{ref}}} {
			g.Expect(databaseMirrors(&cfg, fluxcdv1.DatabaseConfig{Trivy: section}, "trivy")).NotTo(Succeed(), ref)
		}
	}
}

// The messages of the CEL rules of the ScannerConfig CRD.
const (
	errConfigName = "the only accepted name for a ScannerConfig is 'flux-scanner'"
	errCertRef    = "certSecretRef.name must not be empty"
	errProxyRef   = "proxySecretRef.name must not be empty"
	errRetention  = "retention must be at least 1h"
	errTimeoutMin = "timeout must be at least 2m"
	errTimeoutMax = "timeout must be at most 24h"
	errInterval   = "interval must be at least 1m"
	errMaxAge     = "maxAge must be at least 1h"
	errMemory     = "memoryLimit must be greater than zero"
	errTemp       = "tempLimit must be greater than zero"
	errDatabases  = "database.grype and database.trivy cannot both be set"
	errVEXPath    = "path must be relative and must not contain '..'"
)

func TestScannerConfig_NameValidation(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	ns, err := testEnv.CreateNamespace(ctx, "test")
	g.Expect(err).NotTo(HaveOccurred())
	for _, tt := range []struct{ name, wantErr string }{
		{"flux-scanner", ""},
		{"flux-scanner-2", errConfigName},
	} {
		t.Run(tt.name, func(t *testing.T) {
			obj := &fluxcdv1.ScannerConfig{ObjectMeta: metav1.ObjectMeta{Name: tt.name, Namespace: ns.Name}}
			expectValidation(NewWithT(t), testClient.Create(ctx, obj, client.DryRunAll), tt.wantErr)
		})
	}
}

func TestScannerConfig_SpecValidation(t *testing.T) {
	const example = `
registry:
  provider: %s
  certSecretRef: {name: registry-tls}
  proxySecretRef: {name: egress-proxy}
sbom:
  concurrency: 6
  retention: 720h
  job: {memoryLimit: 4Gi, tempLimit: 24Gi, timeout: 20m}
scan:
  concurrency: 2
database:
  interval: 4h
  maxAge: 168h
  certSecretRef: {name: database-mirror-tls}
  proxySecretRef: {name: egress-proxy}
  %s`
	const trivy = `trivy:
    repositories: [registry.internal/aquasec/trivy-db:2, mirror.gcr.io/aquasec/trivy-db:2]
    javaRepositories: [registry.internal/aquasec/trivy-java-db:1, mirror.gcr.io/aquasec/trivy-java-db:1]`

	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	ns, err := testEnv.CreateNamespace(ctx, "test")
	g.Expect(err).NotTo(HaveOccurred())
	strictClient := client.WithFieldValidation(testClient, metav1.FieldValidationStrict)

	configFromSpec := func(g *WithT, spec string) *unstructured.Unstructured {
		obj := &unstructured.Unstructured{}
		obj.SetGroupVersionKind(fluxcdv1.GroupVersion.WithKind(fluxcdv1.ScannerConfigKind))
		obj.SetName(fluxcdv1.ScannerConfigName)
		obj.SetNamespace(ns.Name)
		var content map[string]any
		g.Expect(yaml.Unmarshal([]byte(spec), &content)).To(Succeed())
		obj.Object["spec"] = content
		return obj
	}
	check := func(name, spec, wantErr string) {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			obj := configFromSpec(g, spec)
			expectValidation(g, strictClient.Create(ctx, obj, client.DryRunAll), wantErr)
		})
	}

	for _, tt := range []struct{ name, spec, wantErr string }{
		{"empty spec", `{}`, ""},
		{"Grype example", fmt.Sprintf(example, "aws", `grype: {url: https://mirror.internal/grype/databases}`), ""},
		{"Trivy example", fmt.Sprintf(example, "azure", trivy), ""},
		{"generic provider", `registry: {provider: generic}`, ""},
		{"GCP provider", `registry: {provider: gcp}`, ""},
		{"unknown provider", `registry: {provider: other}`, `Unsupported value: "other"`},
		{"empty registry cert name", `registry: {certSecretRef: {name: ""}}`, errCertRef},
		{"empty registry proxy name", `registry: {proxySecretRef: {name: ""}}`, errProxyRef},
		{"empty database cert name", `database: {certSecretRef: {name: ""}}`, errCertRef},
		{"empty database proxy name", `database: {proxySecretRef: {name: ""}}`, errProxyRef},
		{"missing registry cert name", `registry: {certSecretRef: {}}`, `spec.registry.certSecretRef.name: Required value`},
		{"missing registry proxy name", `registry: {proxySecretRef: {}}`, `spec.registry.proxySecretRef.name: Required value`},
		{"missing database cert name", `database: {certSecretRef: {}}`, `spec.database.certSecretRef.name: Required value`},
		{"missing database proxy name", `database: {proxySecretRef: {}}`, `spec.database.proxySecretRef.name: Required value`},
		{"both engine sections", `database: {grype: {}, trivy: {}}`, errDatabases},
	} {
		check(tt.name, tt.spec, tt.wantErr)
	}

	for _, group := range []string{"sbom", "scan"} {
		for _, tt := range []struct{ count, wantErr string }{
			{"0", "should be greater than or equal to 1"},
			{"1", ""},
			{"64", ""},
			{"65", "should be less than or equal to 64"},
		} {
			check(group+" concurrency "+tt.count, fmt.Sprintf(`%s: {concurrency: %s}`, group, tt.count), tt.wantErr)
		}
	}

	for _, tt := range []struct{ field, spec, minimum, below, wantErr string }{
		{"retention", `sbom: {retention: %s}`, "1h", "59m59s", errRetention},
		{"timeout", `sbom: {job: {timeout: %s}}`, "2m", "1m59s", errTimeoutMin},
		{"interval", `database: {interval: %s}`, "1m", "59s", errInterval},
		{"maxAge", `database: {maxAge: %s}`, "1h", "59m59s", errMaxAge},
	} {
		check(tt.field+" at minimum", fmt.Sprintf(tt.spec, tt.minimum), "")
		check(tt.field+" below minimum", fmt.Sprintf(tt.spec, tt.below), tt.wantErr)
		check(tt.field+" in days", fmt.Sprintf(tt.spec, "1d"), "in body should match")
		check(tt.field+" fractional hours", fmt.Sprintf(tt.spec, "1.5h"), "")
		check(tt.field+" hours and minutes", fmt.Sprintf(tt.spec, "1h30m"), "")
	}
	check("timeout at maximum", `sbom: {job: {timeout: 24h}}`, "")
	check("timeout above maximum", `sbom: {job: {timeout: 24h1s}}`, errTimeoutMax)

	for _, field := range []struct{ name, wantErr string }{{"memoryLimit", errMemory}, {"tempLimit", errTemp}} {
		for _, tt := range []struct{ name, quantity, wantErr string }{
			{"string", `"4Gi"`, ""},
			{"fractional gibibytes", `"1.5Gi"`, ""},
			{"decimal megabytes", `"500M"`, ""},
			{"string zero", `"0"`, `Invalid value: "0": ` + field.wantErr},
			{"string negative", `"-1Gi"`, `Invalid value: "-1Gi": ` + field.wantErr},
			{"integer bytes", `2147483648`, ""},
			{"integer zero", `0`, "Invalid value: 0: " + field.wantErr},
			{"integer negative", `-1`, "Invalid value: -1: " + field.wantErr},
			{"unknown unit", `"4GB"`, "in body should match"},
		} {
			check(field.name+" "+tt.name, fmt.Sprintf(`sbom: {job: {%s: %s}}`, field.name, tt.quantity), tt.wantErr)
		}
	}

	const urlPatternErr = "spec.database.grype.url in body should match"
	const baseURL = "https://mirror.internal/"
	for _, tt := range []struct{ name, url, wantErr string }{
		{"https", "https://mirror.internal", ""},
		{"http", "http://mirror.internal", ""},
		{"listing", baseURL + "v6/latest.json", ""},
		{"port", "https://mirror.internal:8443/grype", ""},
		{"IPv6 with port", "https://[2001:db8::1]:8443/grype", ""},
		{"empty host with port", "https://:443", urlPatternErr},
		{"space in host", "https://a b", urlPatternErr},
		{"space in path", baseURL + "a b", urlPatternErr},
		{"newline in path", baseURL + "a\nb", urlPatternErr},
		{"user", "https://user@mirror.internal", urlPatternErr},
		{"user and password", "https://user:password@mirror.internal", urlPatternErr},
		{"query", baseURL + "latest.json?token=example", urlPatternErr},
		{"fragment", baseURL + "#build", urlPatternErr},
		{"no scheme", "mirror.internal", urlPatternErr},
		{"another scheme", "ftp://mirror.internal", urlPatternErr},
		{"2048 characters", baseURL + strings.Repeat("a", 2048-len(baseURL)), ""},
		{"2049 characters", baseURL + strings.Repeat("a", 2049-len(baseURL)), "spec.database.grype.url: Too long"},
	} {
		check("Grype URL "+tt.name, fmt.Sprintf(`database: {grype: {url: %q}}`, tt.url), tt.wantErr)
	}

	for _, field := range []string{"repositories", "javaRepositories"} {
		path := "spec.database.trivy." + field
		for _, tt := range []struct{ name, items, wantErr string }{
			{"empty list", "", path + " in body should have at least 1 items"},
			{"eight items", strings.Join(repeat(`"registry.internal/trivy-db:2"`, 8), ","), ""},
			{"nine items", strings.Join(repeat(`"registry.internal/trivy-db:2"`, 9), ","), path + ": Too many"},
			{"empty item", `""`, path + "[0] in body should be at least 1 chars long"},
			{"512 characters", strings.Repeat("a", 512), ""},
			{"513 characters", strings.Repeat("a", 513), path + "[0]: Too long"},
		} {
			check(field+" "+tt.name, fmt.Sprintf(`database: {trivy: {%s: [%s]}}`, field, tt.items), tt.wantErr)
		}
	}

	t.Run("empty VEX group", func(t *testing.T) {
		g := NewWithT(t)
		obj := configFromSpec(g, `vex: {}`)
		g.Expect(strictClient.Create(ctx, obj, client.DryRunAll)).To(Succeed())
		g.Expect(obj.Object["spec"]).To(HaveKeyWithValue("vex", BeEmpty()))
	})

	const vexSpec = `vex: {sourceRef: {%s}}`
	for _, kind := range []string{"GitRepository", "OCIRepository", "Bucket", "ExternalArtifact"} {
		check("VEX source "+kind, fmt.Sprintf(vexSpec, "kind: "+kind+", name: distribution"), "")
	}
	for _, tt := range []struct{ name, fields, wantErr string }{
		{"unknown kind", "kind: HelmChart, name: distribution", `Unsupported value: "HelmChart"`},
		{"missing kind", "name: distribution", "spec.vex.sourceRef.kind: Required value"},
		{"missing name", "kind: Bucket", "spec.vex.sourceRef.name: Required value"},
		{"empty name", `kind: Bucket, name: ""`, "spec.vex.sourceRef.name in body should be at least 1 chars long"},
		{"253 character name", "kind: Bucket, name: " + strings.Repeat("a", 253), ""},
		{"254 character name", "kind: Bucket, name: " + strings.Repeat("a", 254), "spec.vex.sourceRef.name: Too long"},
	} {
		check("VEX source "+tt.name, fmt.Sprintf(vexSpec, tt.fields), tt.wantErr)
	}

	for _, tt := range []struct{ name, path, wantErr string }{
		{"absolute", "/vex", errVEXPath},
		{"parent directory", "vex/../other", errVEXPath},
		{"dots within an element", "vex/a..b.json", ""},
		{"leading dot", "./vex", ""},
		{"trailing slash", "vex/", ""},
		{"1024 characters", strings.Repeat("a", 1024), ""},
		{"1025 characters", strings.Repeat("a", 1025), "spec.vex.sourceRef.path: Too long"},
	} {
		check("VEX path "+tt.name, fmt.Sprintf(`vex: {sourceRef: {kind: Bucket, name: distribution, path: %q}}`, tt.path), tt.wantErr)
	}

	t.Run("unknown VEX source field", func(t *testing.T) {
		g := NewWithT(t)
		obj := configFromSpec(g, fmt.Sprintf(vexSpec, "kind: Bucket, name: distribution, namespace: other"))
		err := strictClient.Create(ctx, obj, client.DryRunAll)
		g.Expect(apierrors.IsBadRequest(err)).To(BeTrue(), "expected a bad request, got %v", err)
		g.Expect(err.Error()).To(ContainSubstring(`unknown field "spec.vex.sourceRef.namespace"`))

		g.Expect(testClient.Create(ctx, obj, client.DryRunAll)).To(Succeed())
		ref, found, err := unstructured.NestedStringMap(obj.Object, "spec", "vex", "sourceRef")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(found).To(BeTrue())
		g.Expect(ref).To(Equal(map[string]string{"kind": "Bucket", "name": "distribution"}))
	})
}

func TestScannerConfig_StatusValidation(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	ns, err := testEnv.CreateNamespace(ctx, "test")
	g.Expect(err).NotTo(HaveOccurred())
	obj := &fluxcdv1.ScannerConfig{ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: fluxcdv1.ScannerConfigName}}
	g.Expect(testClient.Create(ctx, obj)).To(Succeed())

	now := metav1.Now().Rfc3339Copy()
	want := fluxcdv1.ScannerConfigStatus{
		Conditions: []metav1.Condition{
			{Type: fluxcdv1.DatabaseReadyCondition, Status: metav1.ConditionTrue, Reason: "Succeeded",
				Message: "Databases are ready", LastTransitionTime: now, ObservedGeneration: obj.Generation},
			{Type: fluxcdv1.DatabaseFetchFailedCondition, Status: metav1.ConditionTrue, Reason: "DownloadFailed",
				Message: "The database mirror does not answer", LastTransitionTime: now, ObservedGeneration: obj.Generation},
			{Type: fluxcdv1.DiskPressureCondition, Status: metav1.ConditionTrue, Reason: "VolumeFull",
				Message: "The volume is too full to take SBOMs", LastTransitionTime: now, ObservedGeneration: obj.Generation},
		},
		Engine:   &fluxcdv1.EngineStatus{Name: "grype", Version: "0.124.0"},
		Database: &fluxcdv1.DatabaseStatus{Build: "20261229T013122Z", BuiltAt: &now},
		VEXSource: &fluxcdv1.VEXSourceStatus{
			LastAppliedRevision:   "v1.0.0",
			LastAppliedDigest:     testDigest("abcd"),
			LastAttemptedRevision: "v1.1.0",
		},
	}
	want.LastHandledReconcileAt = "2026-12-29T08:00:05Z"
	obj.SetConditions(want.Conditions)
	obj.SetLastHandledReconcileAt(want.LastHandledReconcileAt)
	obj.Status.Engine, obj.Status.Database = want.Engine, want.Database
	obj.Status.VEXSource = want.VEXSource
	g.Expect(testClient.Status().Update(ctx, obj, client.FieldValidation(metav1.FieldValidationStrict))).To(Succeed())

	stored := &fluxcdv1.ScannerConfig{}
	g.Expect(testClient.SubResource("status").Get(ctx, obj, stored)).To(Succeed())
	g.Expect(stored.Status).To(BeComparableTo(want))
	g.Expect(stored.GetConditions()).To(BeComparableTo(want.Conditions))

	for _, tt := range []struct{ name, status, wantErr string }{
		{"missing engine name", `engine: {version: "0.124.0"}`, "status.engine.name: Required value"},
		{"missing engine version", `engine: {name: grype}`, "status.engine.version: Required value"},
		{"missing database build", `database: {}`, "status.database.build: Required value"},
		{"build without a timestamp", `database: {build: "20261229T013122Z"}`, ""},
		{"invalid build timestamp", `database: {build: example, builtAt: yesterday}`, "database.builtAt in body must be of type date-time"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			raw := &unstructured.Unstructured{}
			raw.SetGroupVersionKind(fluxcdv1.GroupVersion.WithKind(fluxcdv1.ScannerConfigKind))
			g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(obj), raw)).To(Succeed())
			var status map[string]any
			g.Expect(yaml.Unmarshal([]byte(tt.status), &status)).To(Succeed())
			raw.Object["status"] = status
			expectValidation(g, testClient.Status().Update(ctx, raw, client.DryRunAll), tt.wantErr)
		})
	}
}
