/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package client

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/url"

	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/utils/jsoncompat"
)

// This file covers dynamic ingester configuration: the ingesters that connect for it, the credentials they
// connect with, the kinds they register, and the runners (saved configurations) Gravwell hands them.
// Every call is admin-only.

const (
	LIST_DYNAMIC_INGESTERS_URL         = `/api/list/dynamic-ingesters`
	DYNAMIC_INGESTERS_ID_URL           = `/api/dynamic-ingesters/%s`
	DYNAMIC_INGESTERS_ID_FORGET_URL    = `/api/dynamic-ingesters/%s/forget`
	DYNAMIC_INGESTERS_ID_POOLS_URL     = `/api/dynamic-ingesters/%s/pools`
	INFO_INGESTER_CA_URL               = `/api/info/ingester-ca`
	INGESTER_CREDENTIALS_URL           = `/api/ingester-credentials`
	LIST_INGESTER_CREDENTIALS_URL      = `/api/list/ingester-credentials`
	INGESTER_CREDENTIALS_ID_URL        = `/api/ingester-credentials/%s`
	INGESTER_CREDENTIALS_ID_REGEN_URL  = `/api/ingester-credentials/%s/regenerate`
	INGESTER_CREDENTIALS_ID_REVOKE_URL = `/api/ingester-credentials/%s/revoke`
	LIST_INGESTER_CREDENTIAL_KINDS_URL = `/api/list/ingester-credential-kinds`
	INGESTER_CREDENTIALS_ID_KIND_URL   = `/api/ingester-credentials/%s/kinds/%s`
	LIST_INGESTER_POOLS_URL            = `/api/list/ingester-pools`
	LIST_INGESTER_CLASSES_URL          = `/api/list/ingester-classes`
	INGESTER_RUNNERS_URL               = `/api/ingester-runners`
	LIST_INGESTER_RUNNERS_URL          = `/api/list/ingester-runners`
	INGESTER_RUNNERS_ID_URL            = `/api/ingester-runners/%s`
)

// idURL puts id into the one path segment of format.
// The ID is escaped, so one holding a slash or a dot segment can't address another route.
func idURL(format, id string) (string, error) {
	if id == "" {
		return "", ErrEmptyID
	}
	return fmt.Sprintf(format, url.PathEscape(id)), nil
}

// send issues a request that carries no body and expects none back.
func (c *Client) send(method, pth string) error {
	resp, err := c.reqDriver(method, pth, nil, []int{http.StatusNoContent})
	drainResponse(resp)
	return err
}

//#region ingesters

// ListDynamicIngesters lists the ingesters that have connected for dynamic configuration, connected now or not.
func (c *Client) ListDynamicIngesters(opts types.QueryOptions) (types.DynamicIngesterListResponse, error) {
	return c.post[types.QueryOptions, types.DynamicIngesterListResponse](LIST_DYNAMIC_INGESTERS_URL, &opts)
}

// GetDynamicIngester returns one ingester by its UUID.
func (c *Client) GetDynamicIngester(id string) (di types.DynamicIngester, err error) {
	u, err := idURL(DYNAMIC_INGESTERS_ID_URL, id)
	if err != nil {
		return di, err
	}
	return c.get[types.DynamicIngester](u)
}

// ForgetDynamicIngester removes what an ingester that isn't connected registered, under every credential.
// It keeps the ingester's pools, and the ingester registers again the next time it connects.
func (c *Client) ForgetDynamicIngester(id string) error {
	u, err := idURL(DYNAMIC_INGESTERS_ID_FORGET_URL, id)
	if err != nil {
		return err
	}
	return c.send(http.MethodPut, u)
}

// DeleteDynamicIngester does what ForgetDynamicIngester does and also removes the ingester's pools.
func (c *Client) DeleteDynamicIngester(id string) error {
	u, err := idURL(DYNAMIC_INGESTERS_ID_URL, id)
	if err != nil {
		return err
	}
	return c.delete(u)
}

// SetDynamicIngesterPools replaces the pools an ingester belongs to and returns the pools as stored.
// The UUID doesn't have to belong to an ingester that has connected.
func (c *Client) SetDynamicIngesterPools(id string, pools []string) ([]string, error) {
	u, err := idURL(DYNAMIC_INGESTERS_ID_POOLS_URL, id)
	if err != nil {
		return nil, err
	}
	if pools == nil {
		pools = []string{}
	}
	req := types.DynamicIngesterPools{Pools: pools}
	resp, err := c.put[types.DynamicIngesterPools, types.DynamicIngesterPools](u, &req)
	return resp.Pools, err
}

// ListIngesterPools lists the ingester pools that have at least one member.
func (c *Client) ListIngesterPools(opts types.QueryOptions) (types.IngesterPoolListResponse, error) {
	return c.post[types.QueryOptions, types.IngesterPoolListResponse](LIST_INGESTER_POOLS_URL, &opts)
}

// ListIngesterClasses lists the classes that known ingesters declared.
func (c *Client) ListIngesterClasses(opts types.QueryOptions) (types.IngesterClassListResponse, error) {
	return c.post[types.QueryOptions, types.IngesterClassListResponse](LIST_INGESTER_CLASSES_URL, &opts)
}

//#endregion ingesters

//#region credentials

// GetIngesterCA returns the certificate authority that signs every ingester credential. Its key is never returned.
func (c *Client) GetIngesterCA() (types.IngesterCA, error) {
	return c.get[types.IngesterCA](INFO_INGESTER_CA_URL)
}

// ListIngesterCredentials lists the ingester credentials, revoked or not.
func (c *Client) ListIngesterCredentials(opts types.QueryOptions) (types.IngesterCredentialListResponse, error) {
	return c.post[types.QueryOptions, types.IngesterCredentialListResponse](LIST_INGESTER_CREDENTIALS_URL, &opts)
}

// GetIngesterCredential returns one credential, without its key.
func (c *Client) GetIngesterCredential(id string) (ic types.IngesterCredential, err error) {
	u, err := idURL(INGESTER_CREDENTIALS_ID_URL, id)
	if err != nil {
		return ic, err
	}
	return c.get[types.IngesterCredential](u)
}

// CreateIngesterCredential creates a named credential and returns it with its file.
// This and RegenerateIngesterCredential are the only calls that return the file: Gravwell doesn't keep the private key.
func (c *Client) CreateIngesterCredential(name string) (types.IngesterCredentialWithSecret, error) {
	return c.post[types.IngesterCredentialCreate, types.IngesterCredentialWithSecret](INGESTER_CREDENTIALS_URL, &types.IngesterCredentialCreate{Name: name})
}

// UpdateIngesterCredential renames a credential. Renaming doesn't change the credential's file.
func (c *Client) UpdateIngesterCredential(id string, p types.IngesterCredentialPatch) (ic types.IngesterCredential, err error) {
	u, err := idURL(INGESTER_CREDENTIALS_ID_URL, id)
	if err != nil {
		return ic, err
	}
	return c.patch[types.IngesterCredentialPatch, types.IngesterCredential](u, p)
}

// RegenerateIngesterCredential generates a new key and certificate for a credential and returns its new file.
// The old file stops working at once, and a revocation is cleared.
// The credential keeps its ID, its name and the runners bound to it.
func (c *Client) RegenerateIngesterCredential(id string) (ic types.IngesterCredentialWithSecret, err error) {
	u, err := idURL(INGESTER_CREDENTIALS_ID_REGEN_URL, id)
	if err != nil {
		return ic, err
	}
	// regenerate takes no body, so this can't go through post, which would send a null
	resp, err := c.reqDriver(http.MethodPost, u, nil, nil)
	defer drainResponse(resp)
	if err != nil {
		return ic, err
	}
	if err = json.UnmarshalRead(resp.Body, &ic, jsoncompat.Opts); err != nil {
		return ic, err
	}
	c.objLog.Log("WEB RECV", u, ic)
	return ic, nil
}

// RevokeIngesterCredential withdraws a credential until it is regenerated, and keeps it and the runners bound to it.
func (c *Client) RevokeIngesterCredential(id string) error {
	u, err := idURL(INGESTER_CREDENTIALS_ID_REVOKE_URL, id)
	if err != nil {
		return err
	}
	return c.send(http.MethodPut, u)
}

// DeleteIngesterCredential deletes a credential and every registration filed under it.
// A credential that a runner is bound to can't be deleted.
func (c *Client) DeleteIngesterCredential(id string) error {
	u, err := idURL(INGESTER_CREDENTIALS_ID_URL, id)
	if err != nil {
		return err
	}
	return c.delete(u)
}

//#endregion credentials

//#region kinds

// ListIngesterCredentialKinds lists the kinds that ingesters have registered: the catalog of what can be configured.
// A kind belongs to the credential its ingesters registered it with, so a kind that ingesters on two credentials
// have registered is listed twice, once for each. Filter on CredentialID for one credential's kinds.
func (c *Client) ListIngesterCredentialKinds(opts types.QueryOptions) (types.IngesterKindListResponse, error) {
	return c.post[types.QueryOptions, types.IngesterKindListResponse](LIST_INGESTER_CREDENTIAL_KINDS_URL, &opts)
}

// GetIngesterKind returns a kind's prototype as the ingesters on one credential registered it.
// The prototype lists the variables that a runner of that kind, bound to that credential, can set.
// A kind that only ingesters on other credentials have registered is not found.
func (c *Client) GetIngesterKind(credentialID, kind string) (ik types.IngesterKind, err error) {
	if credentialID == "" || kind == "" {
		return ik, ErrEmptyID
	}
	u := fmt.Sprintf(INGESTER_CREDENTIALS_ID_KIND_URL, url.PathEscape(credentialID), url.PathEscape(kind))
	return c.get[types.IngesterKind](u)
}

//#endregion kinds

//#region runners

// ListIngesterRunners lists the configured runners, and the orphaned runners that ingesters report on.
func (c *Client) ListIngesterRunners(opts types.QueryOptions) (types.IngesterRunnerListResponse, error) {
	return c.post[types.QueryOptions, types.IngesterRunnerListResponse](LIST_INGESTER_RUNNERS_URL, &opts)
}

// GetIngesterRunner returns one runner with where it is meant to run and what each ingester says about it.
func (c *Client) GetIngesterRunner(id string) (ir types.IngesterRunner, err error) {
	u, err := idURL(INGESTER_RUNNERS_ID_URL, id)
	if err != nil {
		return ir, err
	}
	return c.get[types.IngesterRunner](u)
}

// CreateIngesterRunner stores a new runner, bound to one credential, and pushes it to the ingesters it is meant for.
func (c *Client) CreateIngesterRunner(r types.IngesterRunnerCreate) (types.IngesterRunner, error) {
	return c.post[types.IngesterRunnerCreate, types.IngesterRunner](INGESTER_RUNNERS_URL, &r)
}

// UpdateIngesterRunner changes a runner's name, credential, values or assignment. Only what the patch sets changes.
func (c *Client) UpdateIngesterRunner(id string, p types.IngesterRunnerPatch) (ir types.IngesterRunner, err error) {
	u, err := idURL(INGESTER_RUNNERS_ID_URL, id)
	if err != nil {
		return ir, err
	}
	return c.patch[types.IngesterRunnerPatch, types.IngesterRunner](u, p)
}

// DeleteIngesterRunner deletes a runner. Each ingester drops it the next time it polls.
func (c *Client) DeleteIngesterRunner(id string) error {
	u, err := idURL(INGESTER_RUNNERS_ID_URL, id)
	if err != nil {
		return err
	}
	return c.delete(u)
}

//#endregion runners
