// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 Stiftelsen Digipomps and HAVEN contributors

package interop

// What approvers sign over is a language-neutral code with ids
// (OrganizationSummaryCode.swift): the text is put in only when a summary is
// shown, in the approver's language (group_labels.go).
// purpose://candidate.informasjonssystemer-gruppeentitet.localized-labels

import "encoding/json"

// The codes a summary may carry.
const (
	SummaryRoleIssue         = "summary.role-issue"
	SummaryRoleRevoke        = "summary.role-revoke"
	SummaryStatusListGenesis = "summary.status-list-genesis"
	SummaryPolicyAmend       = "summary.policy-amend"
	SummaryCatalogue         = "summary.catalogue"
	SummaryCatalogueOpen     = "summary.catalogue-open"
)

var organizationSummaryCodes = map[string]bool{
	SummaryRoleIssue: true, SummaryRoleRevoke: true, SummaryStatusListGenesis: true,
	SummaryPolicyAmend: true, SummaryCatalogue: true, SummaryCatalogueOpen: true,
}

// SummaryArgument is one argument: a text (an id, or a number written out)
// or a list of ids. Exactly one of the two is used.
type SummaryArgument struct {
	Text   string
	List   []string
	IsList bool
}

func SummaryText(text string) SummaryArgument   { return SummaryArgument{Text: text} }
func SummaryList(list []string) SummaryArgument { return SummaryArgument{List: list, IsList: true} }

// OrganizationSummary is OrganizationSummary: a code and its arguments.
type OrganizationSummary struct {
	Code string
	Args map[string]SummaryArgument
}

// Encoded is the string a proposal carries as its payloadSummary: canonical
// JSON in Foundation key order, as CanonicalPayloadEncoder writes it.
func (s OrganizationSummary) Encoded() string {
	args := map[string]any{}
	for name, argument := range s.Args {
		if argument.IsList {
			list := make([]any, len(argument.List))
			for i, item := range argument.List {
				list[i] = item
			}
			args[name] = list
		} else {
			args[name] = argument.Text
		}
	}
	data, err := CanonicalJSON(map[string]any{"code": s.Code, "args": args}, FoundationOrder)
	if err != nil {
		return ""
	}
	return string(data)
}

// DecodeOrganizationSummary is OrganizationSummary.decode: the summary a
// payloadSummary carries, or false for one that is not of this format, not
// one of its codes, or not written exactly as Encoded writes it.
func DecodeOrganizationSummary(payloadSummary string) (OrganizationSummary, bool) {
	var raw struct {
		Code *string                    `json:"code"`
		Args map[string]json.RawMessage `json:"args"`
	}
	if err := json.Unmarshal([]byte(payloadSummary), &raw); err != nil || raw.Code == nil || raw.Args == nil {
		return OrganizationSummary{}, false
	}
	summary := OrganizationSummary{Code: *raw.Code, Args: map[string]SummaryArgument{}}
	for name, value := range raw.Args {
		var text string
		if err := json.Unmarshal(value, &text); err == nil && string(value) != "null" {
			summary.Args[name] = SummaryText(text)
			continue
		}
		var list []string
		if err := json.Unmarshal(value, &list); err != nil || list == nil {
			return OrganizationSummary{}, false
		}
		summary.Args[name] = SummaryList(list)
	}
	if !organizationSummaryCodes[summary.Code] || summary.Encoded() != payloadSummary {
		return OrganizationSummary{}, false
	}
	return summary, true
}

// TextArg is the text argument name, if it is one.
func (s OrganizationSummary) TextArg(name string) (string, bool) {
	argument, ok := s.Args[name]
	if !ok || argument.IsList {
		return "", false
	}
	return argument.Text, true
}

// ListArg is the list argument name, or nothing.
func (s OrganizationSummary) ListArg(name string) []string {
	argument, ok := s.Args[name]
	if !ok || !argument.IsList {
		return nil
	}
	return argument.List
}
