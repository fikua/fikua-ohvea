package httpapi

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/disclosure"
	"github.com/fikua/fikua-ohvea/services/issuer/web"
)

// WalletNames gives the names of the wallet providers that this issuer accepts.
type WalletNames func(ctx context.Context) ([]string, error)

var infoTemplate = web.Page("info.html")

type infoView struct {
	Title, Text, Note string
	Items             []string
}

// Inform gives the issuer what its public pages say: the wallets it accepts
// (ARF 3.0 ISSU_20) and its disclosure policies (EDP_05). Call it before Routes.
func (h *Handler) Inform(wallets WalletNames, policies disclosure.Policies) {
	h.wallets, h.policies = wallets, policies
}

func (h *Handler) acceptedWallets(w http.ResponseWriter, r *http.Request) {
	view := infoView{
		Title: "Wallets that this issuer accepts",
		Text:  "The issuer gives credentials to the wallets of the providers in the trusted list of wallet providers. These are the providers now:",
		Note:  "The issuer refuses a wallet that its provider revoked, and a wallet whose keys do not have the level that the credential needs. This is a test environment.",
	}
	status := http.StatusOK
	names, err := h.walletNames(r.Context())
	if err != nil {
		slog.WarnContext(r.Context(), "no list of wallet providers", "error.type", "trust.list_unavailable", "error.message", err.Error())
		status, view.Text = http.StatusServiceUnavailable, "The trusted list of wallet providers is not available now. Try again in some minutes."
	}
	view.Items = names
	renderPage(w, status, infoTemplate, view)
}

func (h *Handler) walletNames(ctx context.Context) ([]string, error) {
	if h.wallets == nil {
		return nil, nil
	}
	return h.wallets(ctx)
}

func (h *Handler) disclosurePolicy(w http.ResponseWriter, r *http.Request) {
	policy, ok := h.policies.ByName(r.PathValue("name"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	view := infoView{Title: "Who may ask for this credential", Text: policy.Description,
		Note: "Your wallet tells you when somebody else asks for it. You decide. The policy is of " + policy.Authority + "."}
	for _, rp := range policy.RelyingParties {
		view.Items = append(view.Items, rp.Name+" ("+rp.Identifier+", "+rp.Service+")")
	}
	for _, entitlement := range policy.Entitlements {
		view.Items = append(view.Items, "Services registered as "+entitlement)
	}
	for _, root := range policy.Roots {
		view.Items = append(view.Items, "Services whose registration is signed under "+root.Issuer+" (serial number "+root.Serial+")")
	}
	renderPage(w, http.StatusOK, infoTemplate, view)
}
