/*
Copyright 2021 The cert-manager Authors.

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
	"testing"

	"github.com/stretchr/testify/assert"
	"k8s.io/apimachinery/pkg/util/validation/field"

	policyapi "github.com/cert-manager/approver-policy/pkg/apis/policy/v1alpha1"
	"github.com/cert-manager/approver-policy/pkg/approver"
)

func Test_Validate(t *testing.T) {
	tests := map[string]struct {
		policy      *policyapi.CertificateRequestPolicy
		expResponse approver.WebhookValidationResponse
	}{
		"if policy contains no allowed, expect a Allowed=true response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: nil,
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: true,
				Errors:  nil,
			},
		},
		"if policy contains 'required' validation errors, expect an Allowed=false response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						CommonName:     &policyapi.CertificateRequestPolicyAllowedString{Required: new(true), Value: nil},
						DNSNames:       &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: nil},
						IPAddresses:    &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: nil},
						URIs:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: nil},
						EmailAddresses: &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: nil},
						Subject: &policyapi.CertificateRequestPolicyAllowedX509Subject{
							Organizations:       &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: nil},
							Countries:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: nil},
							OrganizationalUnits: &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: nil},
							Localities:          &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: nil},
							Provinces:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: nil},
							StreetAddresses:     &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: nil},
							PostalCodes:         &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: nil},
							SerialNumber:        &policyapi.CertificateRequestPolicyAllowedString{Required: new(true), Value: nil},
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: false,
				Errors: field.ErrorList{
					field.Required(field.NewPath("spec.allowed.dnsNames.values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.ipAddresses.values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.uris.values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.emailAddresses.values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.subject.organizations.values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.subject.countries.values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.subject.organizationalUnits.values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.subject.localities.values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.subject.provinces.values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.subject.streetAddresses.values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.subject.postalCodes.values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.commonName.value"), "at least one of 'value' or 'validations' must be defined if field is 'required'"),
					field.Required(field.NewPath("spec.allowed.subject.serialNumber.value"), "at least one of 'value' or 'validations' must be defined if field is 'required'"),
				},
			},
		},
		"if policy contains all non-subject required and they have values, expect a Allowed=true response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						CommonName:     &policyapi.CertificateRequestPolicyAllowedString{Required: new(true), Value: new("")},
						DNSNames:       &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
						IPAddresses:    &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
						URIs:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
						EmailAddresses: &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
						Subject: &policyapi.CertificateRequestPolicyAllowedX509Subject{
							Organizations:       &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(false), Values: &[]string{}},
							Countries:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(false), Values: &[]string{}},
							OrganizationalUnits: &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(false), Values: &[]string{}},
							Localities:          &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(false), Values: &[]string{}},
							Provinces:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(false), Values: nil},
							StreetAddresses:     &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(false), Values: &[]string{}},
							PostalCodes:         &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(false), Values: nil},
							SerialNumber:        &policyapi.CertificateRequestPolicyAllowedString{Required: new(true), Value: new("")},
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: true,
				Errors:  nil,
			},
		},
		"if policy contains all required but values are defined, expect a Allowed=true response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						CommonName:     &policyapi.CertificateRequestPolicyAllowedString{Required: new(true), Value: new("")},
						DNSNames:       &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
						IPAddresses:    &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
						URIs:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
						EmailAddresses: &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
						Subject: &policyapi.CertificateRequestPolicyAllowedX509Subject{
							Organizations:       &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
							Countries:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
							OrganizationalUnits: &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
							Localities:          &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
							Provinces:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
							StreetAddresses:     &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
							PostalCodes:         &policyapi.CertificateRequestPolicyAllowedStringSlice{Required: new(true), Values: &[]string{}},
							SerialNumber:        &policyapi.CertificateRequestPolicyAllowedString{Required: new(true), Value: new("")},
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: true,
				Errors:  nil,
			},
		},
		"if policy contains invalid CEL validations, expect an Allowed=false response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						CommonName:     &policyapi.CertificateRequestPolicyAllowedString{Validations: []policyapi.ValidationRule{{Rule: "cel"}}},
						DNSNames:       &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self > 2"}}},
						IPAddresses:    &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self && false"}}},
						URIs:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.exists(x, p)"}}},
						EmailAddresses: &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self"}}},
						Subject: &policyapi.CertificateRequestPolicyAllowedX509Subject{
							Organizations:       &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self == '"}}},
							Countries:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.length < 24"}}},
							OrganizationalUnits: &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: ""}}},
							Localities:          &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "cr.name[1] > 2"}}},
							Provinces:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "cel"}}},
							StreetAddresses:     &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "cel"}}},
							PostalCodes:         &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "cel"}}},
							SerialNumber:        &policyapi.CertificateRequestPolicyAllowedString{Validations: []policyapi.ValidationRule{{Rule: "cel"}}},
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: false,
				Errors: field.ErrorList{
					field.Invalid(field.NewPath("spec.allowed.dnsNames.validations[0]"), "self > 2", "ERROR: <input>:1:6: found no matching overload for '_>_' applied to '(string, int)'\n | self > 2\n | .....^"),
					field.Invalid(field.NewPath("spec.allowed.ipAddresses.validations[0]"), "self && false", "ERROR: <input>:1:1: expected type 'bool' but found 'string'\n | self && false\n | ^"),
					field.Invalid(field.NewPath("spec.allowed.uris.validations[0]"), "self.exists(x, p)", "ERROR: <input>:1:1: expression of type 'string' cannot be range of a comprehension (must be list, map, or dynamic)\n | self.exists(x, p)\n | ^\nERROR: <input>:1:16: undeclared reference to 'p'\n | self.exists(x, p)\n | ...............^"),
					field.Invalid(field.NewPath("spec.allowed.emailAddresses.validations[0]"), "self", "got string, wanted bool result type"),
					field.Invalid(field.NewPath("spec.allowed.subject.organizations.validations[0]"), "self == '", "ERROR: <input>:1:9: Syntax error: token recognition error at: '''\n | self == '\n | ........^\nERROR: <input>:1:10: Syntax error: mismatched input '<EOF>' expecting {'[', '{', '(', '.', '-', '!', 'true', 'false', 'null', NUM_FLOAT, NUM_INT, NUM_UINT, STRING, BYTES, IDENTIFIER}\n | self == '\n | .........^"),
					field.Invalid(field.NewPath("spec.allowed.subject.countries.validations[0]"), "self.length < 24", "ERROR: <input>:1:5: type 'string' does not support field selection\n | self.length < 24\n | ....^"),
					field.Invalid(field.NewPath("spec.allowed.subject.organizationalUnits.validations[0]"), "", "ERROR: <input>:1:0: Syntax error: mismatched input '<EOF>' expecting {'[', '{', '(', '.', '-', '!', 'true', 'false', 'null', NUM_FLOAT, NUM_INT, NUM_UINT, STRING, BYTES, IDENTIFIER}"),
					field.Invalid(field.NewPath("spec.allowed.subject.localities.validations[0]"), "cr.name[1] > 2", "ERROR: <input>:1:8: found no matching overload for '_[_]' applied to '(string, int)'\n | cr.name[1] > 2\n | .......^"),
					field.Invalid(field.NewPath("spec.allowed.subject.provinces.validations[0]"), "cel", "ERROR: <input>:1:1: undeclared reference to 'cel'\n | cel\n | ^"),
					field.Invalid(field.NewPath("spec.allowed.subject.streetAddresses.validations[0]"), "cel", "ERROR: <input>:1:1: undeclared reference to 'cel'\n | cel\n | ^"),
					field.Invalid(field.NewPath("spec.allowed.subject.postalCodes.validations[0]"), "cel", "ERROR: <input>:1:1: undeclared reference to 'cel'\n | cel\n | ^"),
					field.Invalid(field.NewPath("spec.allowed.commonName.validations[0]"), "cel", "ERROR: <input>:1:1: undeclared reference to 'cel'\n | cel\n | ^"),
					field.Invalid(field.NewPath("spec.allowed.subject.serialNumber.validations[0]"), "cel", "ERROR: <input>:1:1: undeclared reference to 'cel'\n | cel\n | ^"),
				},
			},
		},
		"if policy contains valid CEL validations, expect a Allowed=true response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						CommonName:     &policyapi.CertificateRequestPolicyAllowedString{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
						DNSNames:       &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
						IPAddresses:    &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
						URIs:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
						EmailAddresses: &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
						Subject: &policyapi.CertificateRequestPolicyAllowedX509Subject{
							Organizations:       &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
							Countries:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
							OrganizationalUnits: &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
							Localities:          &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
							Provinces:           &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
							StreetAddresses:     &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
							PostalCodes:         &policyapi.CertificateRequestPolicyAllowedStringSlice{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
							SerialNumber:        &policyapi.CertificateRequestPolicyAllowedString{Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: true,
				Errors:  nil,
			},
		},
		"if policy contains invalid allowed.otherNames entries, expect an Allowed=false response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						OtherNames: []policyapi.CertificateRequestPolicyAllowedOtherName{
							{OID: "1.3.6.1.4.1.311.20.2.3", Required: new(true)},
							{OID: "1.2.840.113549.1.9.1", Validations: []policyapi.ValidationRule{{Rule: "cel"}}},
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: false,
				Errors: field.ErrorList{
					field.Required(field.NewPath("spec.allowed.otherNames[0].values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Invalid(field.NewPath("spec.allowed.otherNames[1].validations[0]"), "cel", "ERROR: <input>:1:1: undeclared reference to 'cel'\n | cel\n | ^"),
				},
			},
		},
		"if policy contains valid allowed.otherNames entries, expect a Allowed=true response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						OtherNames: []policyapi.CertificateRequestPolicyAllowedOtherName{
							{OID: "1.3.6.1.4.1.311.20.2.3", Required: new(true), Values: &[]string{"*@example.com"}, Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: true,
				Errors:  nil,
			},
		},
		"if allowed.otherNames has a malformed or non-canonical OID, expect an Allowed=false response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						OtherNames: []policyapi.CertificateRequestPolicyAllowedOtherName{
							{OID: "1.3.6.1.4.1.311.20.02.3", Values: &[]string{"*"}}, // non-canonical (leading zero)
							{OID: "not-an-oid", Values: &[]string{"*"}},              // malformed
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: false,
				Errors: field.ErrorList{
					field.Invalid(field.NewPath("spec.allowed.otherNames[0].oid"), "1.3.6.1.4.1.311.20.02.3", "must be a valid, canonical dotted ASN.1 object identifier (e.g. \"1.3.6.1.4.1.311.20.2.3\")"),
					field.Invalid(field.NewPath("spec.allowed.otherNames[1].oid"), "not-an-oid", "must be a valid, canonical dotted ASN.1 object identifier (e.g. \"1.3.6.1.4.1.311.20.2.3\")"),
				},
			},
		},
		"if allowed.otherUsages has a malformed OID or an OID with a named usage, expect an Allowed=false response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						OtherUsages: []policyapi.CertificateRequestPolicyAllowedOtherUsage{
							{OID: "1.3.6.1.4.1.311.20.2.2"}, // valid: Microsoft Smart Card Logon
							{OID: "not-an-oid"},             // malformed
							{OID: "1.3.6.1.5.5.7.3.1"},      // "server auth"
							{OID: "1"},                      // too few arcs
							{OID: "3.1"},                    // first arc is greater than 2
							{OID: "1.40.1"},                 // second arc is greater than 39
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: false,
				Errors: field.ErrorList{
					field.Invalid(field.NewPath("spec.allowed.otherUsages[1].oid"), "not-an-oid", "must be a valid, canonical dotted ASN.1 object identifier (e.g. \"1.3.6.1.4.1.311.20.2.3\")"),
					field.Invalid(field.NewPath("spec.allowed.otherUsages[2].oid"), "1.3.6.1.5.5.7.3.1", "this OID has a named key usage; configure it in allowed.usages instead of otherUsages"),
					field.Invalid(field.NewPath("spec.allowed.otherUsages[3].oid"), "1", "must be a valid, canonical dotted ASN.1 object identifier (e.g. \"1.3.6.1.4.1.311.20.2.3\")"),
					field.Invalid(field.NewPath("spec.allowed.otherUsages[4].oid"), "3.1", "must be a valid, canonical dotted ASN.1 object identifier (e.g. \"1.3.6.1.4.1.311.20.2.3\")"),
					field.Invalid(field.NewPath("spec.allowed.otherUsages[5].oid"), "1.40.1", "must be a valid, canonical dotted ASN.1 object identifier (e.g. \"1.3.6.1.4.1.311.20.2.3\")"),
				},
			},
		},
		"if policy contains invalid allowed.subject.otherAttributes entries, expect an Allowed=false response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						Subject: &policyapi.CertificateRequestPolicyAllowedX509Subject{
							OtherAttributes: []policyapi.CertificateRequestPolicyAllowedSubjectOtherAttribute{
								{OID: "1.2.840.113549.1.9.1", Required: new(true)},
								{OID: "0.9.2342.19200300.100.1.25", Validations: []policyapi.ValidationRule{{Rule: "cel"}}},
							},
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: false,
				Errors: field.ErrorList{
					field.Required(field.NewPath("spec.allowed.subject.otherAttributes[0].values"), "at least one of 'values' or 'validations' must be defined if field is 'required'"),
					field.Invalid(field.NewPath("spec.allowed.subject.otherAttributes[1].validations[0]"), "cel", "ERROR: <input>:1:1: undeclared reference to 'cel'\n | cel\n | ^"),
				},
			},
		},
		"if policy contains valid allowed.subject.otherAttributes entries, expect a Allowed=true response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						Subject: &policyapi.CertificateRequestPolicyAllowedX509Subject{
							OtherAttributes: []policyapi.CertificateRequestPolicyAllowedSubjectOtherAttribute{
								{OID: "1.2.840.113549.1.9.1", Required: new(true), Values: &[]string{"*@example.com"}, Validations: []policyapi.ValidationRule{{Rule: "self.size() > 2"}}},
							},
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: true,
				Errors:  nil,
			},
		},
		"if allowed.subject.otherAttributes has a named or malformed OID, expect an Allowed=false response": {
			policy: &policyapi.CertificateRequestPolicy{
				Spec: policyapi.CertificateRequestPolicySpec{
					Allowed: &policyapi.CertificateRequestPolicyAllowed{
						Subject: &policyapi.CertificateRequestPolicyAllowedX509Subject{
							OtherAttributes: []policyapi.CertificateRequestPolicyAllowedSubjectOtherAttribute{
								{OID: "2.5.4.3", Values: &[]string{"*"}},    // commonName — a named OID
								{OID: "1.2.3.04", Values: &[]string{"*"}},   // non-canonical
								{OID: "not-an-oid", Values: &[]string{"*"}}, // malformed
								{OID: "1.2.3.-4", Values: &[]string{"*"}},   // negative arc
							},
						},
					},
				},
			},
			expResponse: approver.WebhookValidationResponse{
				Allowed: false,
				Errors: field.ErrorList{
					field.Invalid(field.NewPath("spec.allowed.subject.otherAttributes[0].oid"), "2.5.4.3", "this OID is covered by a dedicated allowed.commonName / allowed.subject.* field; configure it there instead of otherAttributes"),
					field.Invalid(field.NewPath("spec.allowed.subject.otherAttributes[1].oid"), "1.2.3.04", "must be a valid, canonical dotted ASN.1 object identifier (e.g. \"1.3.6.1.4.1.311.20.2.3\")"),
					field.Invalid(field.NewPath("spec.allowed.subject.otherAttributes[2].oid"), "not-an-oid", "must be a valid, canonical dotted ASN.1 object identifier (e.g. \"1.3.6.1.4.1.311.20.2.3\")"),
					field.Invalid(field.NewPath("spec.allowed.subject.otherAttributes[3].oid"), "1.2.3.-4", "OID arcs must be non-negative"),
				},
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			response, err := Approver().Validate(t.Context(), test.policy)
			assert.NoError(t, err)
			assert.Equal(t, test.expResponse, response)
		})
	}
}
