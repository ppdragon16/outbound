/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2023, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"fmt"
	"strings"

	"github.com/daeuniverse/outbound/common"
)

type FromLinkCreator func(link string) (dialer Dialer, property *Property, err error)

var fromLinkCreators = make(map[string]FromLinkCreator)

func FromLinkRegister(name string, creator FromLinkCreator) {
	fromLinkCreators[name] = creator
}

func NewFromLink(link string) (dialers []Dialer, property *Property, err error) {
	/// Get overwritten name.
	overwrittenName, linklike := common.GetTagFromLinkLikePlaintext(link)
	links := strings.SplitSeq(linklike, "->")
	for link := range links {
		link = strings.TrimSpace(link)
		scheme, _, hasScheme := strings.Cut(link, "://")
		if !hasScheme || scheme == "" {
			return nil, nil, fmt.Errorf("invalid link: missing scheme")
		}
		scheme = strings.ToLower(scheme)
		creator, ok := fromLinkCreators[scheme]
		if !ok {
			return nil, nil, fmt.Errorf("unexpected link type: %v", scheme)
		}
		s, currentProperty, err := creator(link)
		if err != nil {
			return nil, nil, fmt.Errorf("create %v: %w", link, err)
		}
		overrides, err := ParseNodeOverridesFromLink(link)
		if err != nil {
			return nil, nil, fmt.Errorf("parse overrides for %v: %w", link, err)
		}
		if !overrides.IsEmpty() {
			s = wrapWithNodeOverrides(s, overrides)
			if currentProperty != nil {
				currentProperty.Link = currentProperty.Link + "|" + overrides.CanonicalKey()
			}
		}
		dialers = append(dialers, s)
		if property == nil {
			property = currentProperty
		} else {
			property.Name = fmt.Sprintf("%s->%s", property.Name, currentProperty.Name)
			property.Protocol = fmt.Sprintf("%s->%s", property.Protocol, currentProperty.Protocol)
			property.Address = fmt.Sprintf("%s->%s", property.Address, currentProperty.Address)
			property.Link = fmt.Sprintf("%s->%s", property.Link, currentProperty.Link)
		}
	}
	if property != nil && overwrittenName != "" {
		property.Name = overwrittenName
	}
	return
}
