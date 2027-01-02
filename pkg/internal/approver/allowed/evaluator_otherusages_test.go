/*
Copyright 2026 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package allowed

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	utilpki "github.com/cert-manager/cert-manager/pkg/util/pki"
	"github.com/cert-manager/cert-manager/test/unit/gen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	policyapi "github.com/cert-manager/approver-policy/pkg/apis/policy/v1alpha1"
	"github.com/cert-manager/approver-policy/pkg/approver"
)

var (
	testOIDSmartCardLogon = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
	testOIDMongoDBCluster = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 34601, 2, 1, 1}
)

// withExtKeyUsage adds an Extended Key Usage extension to the CSR. It holds
// the named usages followed by the given OIDs, which have no named usage.
func withExtKeyUsage(t *testing.T, named []x509.ExtKeyUsage, other ...asn1.ObjectIdentifier) gen.CSRModifier {
	t.Helper()
	ext, err := utilpki.MarshalExtKeyUsage(named, other)
	require.NoError(t, err)
	return func(c *x509.CertificateRequest) error {
		c.ExtraExtensions = append(c.ExtraExtensions, ext)
		return nil
	}
}

func TestEvaluate_OtherUsages(t *testing.T) {
	serverAuth := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}

	tests := map[string]struct {
		csrModifiers []gen.CSRModifier
		otherUsages  []policyapi.CertificateRequestPolicyAllowedOtherUsage
		expResult    approver.EvaluationResult
		// expInMessage and expNotInMessage are checked only when denied.
		expInMessage    string
		expNotInMessage string
	}{
		"an OID without a named usage is denied if the policy does not list it": {
			csrModifiers: []gen.CSRModifier{withExtKeyUsage(t, serverAuth, testOIDSmartCardLogon)},
			expResult:    approver.ResultDenied,
			expInMessage: testOIDSmartCardLogon.String(),
		},
		"an OID without a named usage is not denied if the policy lists it": {
			csrModifiers: []gen.CSRModifier{withExtKeyUsage(t, serverAuth, testOIDSmartCardLogon)},
			otherUsages:  []policyapi.CertificateRequestPolicyAllowedOtherUsage{{OID: testOIDSmartCardLogon.String()}},
			expResult:    approver.ResultNotDenied,
		},
		"only the OID that the policy does not list is reported": {
			csrModifiers:    []gen.CSRModifier{withExtKeyUsage(t, serverAuth, testOIDMongoDBCluster, testOIDSmartCardLogon)},
			otherUsages:     []policyapi.CertificateRequestPolicyAllowedOtherUsage{{OID: testOIDMongoDBCluster.String()}},
			expResult:       approver.ResultDenied,
			expInMessage:    testOIDSmartCardLogon.String(),
			expNotInMessage: testOIDMongoDBCluster.String(),
		},
		"an OID with a named usage is not checked against otherUsages": {
			csrModifiers: []gen.CSRModifier{withExtKeyUsage(t, serverAuth)},
			expResult:    approver.ResultNotDenied,
		},
		"an extension that cannot be decoded is denied": {
			csrModifiers: []gen.CSRModifier{func(c *x509.CertificateRequest) error {
				c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{
					Id:    utilpki.OIDExtensionExtendedKeyUsage,
					Value: []byte("not ASN.1"),
				})
				return nil
			}},
			expResult:    approver.ResultDenied,
			expInMessage: "could not be decoded",
		},
		"a CSR without the extension is not denied": {
			expResult: approver.ResultNotDenied,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			policy := &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						OtherUsages: test.otherUsages,
					},
				},
			}
			resp, err := Approver().Evaluate(t.Context(), policy,
				gen.CertificateRequest("", gen.SetCertificateRequestCSR(csrFrom(t, test.csrModifiers...))))
			require.NoError(t, err)
			assert.Equal(t, test.expResult, resp.Result, "message: %s", resp.Message)
			if test.expInMessage != "" {
				assert.Contains(t, resp.Message, test.expInMessage)
			}
			if test.expNotInMessage != "" {
				assert.NotContains(t, resp.Message, test.expNotInMessage)
			}
		})
	}
}
