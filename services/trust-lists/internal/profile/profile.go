// Package profile has one constructor per LoTE profile of ETSI TS 119 602
// V1.1.1 (Annexes D to H) and the profiles of our own (the rulebook lists and
// the list of lists). A profile holds the fixed values the annex lays down;
// package build fills the rest from the list definition.
package profile

import (
	"fmt"
	"sort"
	"time"

	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
)

// IdentifierBase is the root of the URIs of the profiles of our own. They are
// identifiers, not locations: they do not change with TRUST_LISTS_BASE_URL.
const IdentifierBase = "https://ohvea-trust.fikua.com"

// ETSI URIs shared by several profiles (Annex C).
const (
	etsiBase      = "http://uri.etsi.org/19602" // NOSONAR: a registered URI (identifier), not a location
	etsiMemberCC  = etsiBase + "/ListOfTrustedEntities/"
	historyAll    = 65535 // HistoricalInformationPeriod: never remove history
	versionNumber = 1
)

// Profile is the set of fixed values of one list profile.
type Profile struct {
	ID                          string
	LoTEVersionIdentifier       int
	LoTEType                    string
	StatusDeterminationApproach string
	SchemeTypeCommunityRules    string
	// ServiceTypes maps each kind of service that the profile allows to its
	// service type identifier.
	ServiceTypes map[model.ServiceKind]string
	// ServiceStatus, when set, is present in every service together with its
	// StatusStartingTime (Annex H only).
	ServiceStatus string
	// ServiceStatusWithdrawn is the status of a service that is not to be
	// trusted any more, in the same profiles.
	ServiceStatusWithdrawn string
	// HistoricalInformationPeriod is absent when nil.
	HistoricalInformationPeriod *int
	// SelfPointer: the list points to itself (Annexes D, E, F and G).
	SelfPointer bool
	// ListOfLists: the list has no entities, only pointers to every other list.
	ListOfLists bool
	// HistoryURI: SchemeInformationURI carries a link to the previous
	// instances of the list (all annexes but H).
	HistoryURI bool
	// TEInformationCC is the prefix of the URI "<prefix>CC" of the member
	// state; empty when the profile does not ask for it.
	TEInformationCC string
	// TEAddressCC says the URI above goes in the TE electronic address (Annex H)
	// instead of the TE information URI.
	TEAddressCC bool
	// TradeNameLaw: the trade name also carries the law reference (Annex H).
	TradeNameLaw bool
	// NextUpdateMonths is the maximum between issue and next update.
	NextUpdateMonths int
}

// MaxNextUpdate is the latest NextUpdate allowed for a list issued at issue.
func (p Profile) MaxNextUpdate(issue time.Time) time.Time {
	return issue.UTC().AddDate(0, p.NextUpdateMonths, 0)
}

// TEInformationURI returns the member-state URI for countryCode, or "".
func (p Profile) TEInformationURI(countryCode string) string {
	if p.TEInformationCC == "" {
		return ""
	}
	return p.TEInformationCC + countryCode
}

// etsiServices are the two service types of an ETSI profile: kind is the
// segment after SvcType, e.g. "PID" gives .../SvcType/PID/Issuance and
// .../SvcType/PID/Revocation.
func etsiServices(kind string) map[model.ServiceKind]string {
	return map[model.ServiceKind]string{
		model.ServiceIssuance:   etsiBase + "/SvcType/" + kind + "/Issuance",
		model.ServiceRevocation: etsiBase + "/SvcType/" + kind + "/Revocation",
	}
}

func pidProviders() Profile {
	return Profile{
		ID:                          "pid-providers",
		LoTEVersionIdentifier:       versionNumber,
		LoTEType:                    etsiBase + "/LoTEType/EUPIDProvidersList",
		StatusDeterminationApproach: etsiBase + "/PIDProvidersList/StatusDetn/EU",
		SchemeTypeCommunityRules:    etsiBase + "/PIDProviders/schemerules/EU",
		ServiceTypes:                etsiServices("PID"),
		SelfPointer:                 true,
		HistoryURI:                  true,
		TEInformationCC:             etsiMemberCC + "PIDProvider/",
		NextUpdateMonths:            6,
	}
}

func walletProviders() Profile {
	return Profile{
		ID:                          "wallet-providers",
		LoTEVersionIdentifier:       versionNumber,
		LoTEType:                    etsiBase + "/LoTEType/EUWalletProvidersList",
		StatusDeterminationApproach: etsiBase + "/WalletProvidersList/StatusDetn/EU",
		SchemeTypeCommunityRules:    etsiBase + "/WalletProvidersList/schemerules/EU",
		ServiceTypes:                etsiServices("WalletSolution"),
		SelfPointer:                 true,
		HistoryURI:                  true,
		TEInformationCC:             etsiMemberCC + "WalletProvider/",
		NextUpdateMonths:            6,
	}
}

func accessCertificateProviders() Profile {
	return Profile{
		ID:                          "access-certificate-providers",
		LoTEVersionIdentifier:       versionNumber,
		LoTEType:                    etsiBase + "/LoTEType/EUWRPACProvidersList",
		StatusDeterminationApproach: etsiBase + "/WRPACProvidersList/StatusDetn/EU",
		SchemeTypeCommunityRules:    etsiBase + "/WRPACProvidersList/schemerules/EU",
		ServiceTypes:                etsiServices("WRPAC"),
		SelfPointer:                 true,
		HistoryURI:                  true,
		TEInformationCC:             etsiMemberCC + "WRPACProvider/",
		NextUpdateMonths:            6,
	}
}

func registrationCertificateProviders() Profile {
	return Profile{
		ID:                    "registration-certificate-providers",
		LoTEVersionIdentifier: versionNumber,
		LoTEType:              etsiBase + "/LoTEType/EUWRPRCProvidersList",
		// Annex C.2.2 and Table G.1 write "WRPRCrovidersList" (sic); the
		// URI is used as registered.
		StatusDeterminationApproach: etsiBase + "/WRPRCrovidersList/StatusDetn/EU",
		SchemeTypeCommunityRules:    etsiBase + "/WRPRCProvidersList/schemerules/EU",
		ServiceTypes:                etsiServices("WRPRC"),
		SelfPointer:                 true,
		HistoryURI:                  true,
		TEInformationCC:             etsiMemberCC + "WRPRCProvider/",
		NextUpdateMonths:            6,
	}
}

func pubEAAProviders() Profile {
	h := historyAll
	return Profile{
		ID:                          "pub-eaa-providers",
		LoTEVersionIdentifier:       versionNumber,
		LoTEType:                    etsiBase + "/LoTEType/EUPubEAAProvidersList",
		StatusDeterminationApproach: etsiBase + "/PubEAAProvidersList/StatusDetn/EU",
		SchemeTypeCommunityRules:    etsiBase + "/PubEAAProvidersList/schemerules/EU",
		ServiceTypes:                etsiServices("PubEAA"),
		ServiceStatus:               etsiBase + "/PubEAAProvidersList/SvcStatus/notified",
		ServiceStatusWithdrawn:      etsiBase + "/PubEAAProvidersList/SvcStatus/withdrawn",
		HistoricalInformationPeriod: &h,
		TEInformationCC:             etsiMemberCC + "PubEAAProvider/",
		TEAddressCC:                 true,
		TradeNameLaw:                true,
		NextUpdateMonths:            6,
	}
}

// rulebookEAAProviders is a profile of our own: the trust anchors of the
// non-qualified EAA of a rulebook (ARF 6.3.2.4).
func rulebookEAAProviders() Profile {
	return Profile{
		ID:                          "rulebook-eaa-providers",
		LoTEVersionIdentifier:       versionNumber,
		LoTEType:                    IdentifierBase + "/lote-type/rulebook-eaa-providers",
		StatusDeterminationApproach: IdentifierBase + "/status-determination/rulebook-eaa-providers",
		SchemeTypeCommunityRules:    IdentifierBase + "/scheme-rules/rulebook-eaa-providers",
		ServiceTypes:                map[model.ServiceKind]string{model.ServiceIssuance: IdentifierBase + "/service-type/eaa-issuance"},
		SelfPointer:                 true,
		HistoryURI:                  true,
		NextUpdateMonths:            6,
	}
}

// listOfLists is a profile of our own: a LoTE with no entities whose pointers
// reference every other list (TS 119 602 clause 6.3.13).
func listOfLists() Profile {
	return Profile{
		ID:                          "list-of-lists",
		LoTEVersionIdentifier:       versionNumber,
		LoTEType:                    IdentifierBase + "/lote-type/list-of-lotes",
		StatusDeterminationApproach: IdentifierBase + "/status-determination/list-of-lotes",
		SchemeTypeCommunityRules:    IdentifierBase + "/scheme-rules/list-of-lotes",
		ListOfLists:                 true,
		HistoryURI:                  true,
		NextUpdateMonths:            6,
	}
}

var constructors = map[string]func() Profile{
	"pid-providers":                      pidProviders,
	"wallet-providers":                   walletProviders,
	"access-certificate-providers":       accessCertificateProviders,
	"registration-certificate-providers": registrationCertificateProviders,
	"pub-eaa-providers":                  pubEAAProviders,
	"rulebook-eaa-providers":             rulebookEAAProviders,
	"list-of-lists":                      listOfLists,
}

// Get returns the profile with the given id.
func Get(id string) (Profile, error) {
	c, ok := constructors[id]
	if !ok {
		return Profile{}, fmt.Errorf("profile: unknown profile %q (known: %v)", id, IDs())
	}
	return c(), nil
}

// IDs lists the known profile ids, sorted.
func IDs() []string {
	ids := make([]string, 0, len(constructors))
	for id := range constructors {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
