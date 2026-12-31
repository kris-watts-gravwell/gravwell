/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package client

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"io"
	"mime/multipart"
	"net/http"

	"github.com/gravwell/gravwell/v4/client/queryparams"
	"github.com/gravwell/gravwell/v4/client/types"
	"github.com/gravwell/gravwell/v4/utils/jsoncompat"
)

// This file covers delivered ingester plugins: the versions Gravwell stores, which one is enabled, and
// which credentials it is offered to. Every call is admin-only.

const (
	INGESTER_PLUGINS_KIND_URL                = `/api/ingester-plugins/%s`
	LIST_INGESTER_PLUGINS_URL                = `/api/list/ingester-plugins`
	INGESTER_PLUGIN_VERSIONS_URL             = `/api/ingester-plugin-versions`
	INGESTER_PLUGIN_VERSIONS_DIGEST_URL      = `/api/ingester-plugin-versions/%s`
	INGESTER_PLUGIN_VERSIONS_DIGEST_MANIFEST = `/api/ingester-plugin-versions/%s/manifest`
	INGESTER_PLUGIN_VERSIONS_DIGEST_LICENSE  = `/api/ingester-plugin-versions/%s/license`
	INGESTER_PLUGIN_VERSIONS_DIGEST_CONTENT  = `/api/ingester-plugin-versions/%s/content`
	LIST_INGESTER_PLUGIN_VERSIONS_URL        = `/api/list/ingester-plugin-versions`

	// ingesterPluginPart is the part of an upload that holds the archive.
	ingesterPluginPart = `Package`
)

// AsIngesterPluginError returns why a request about delivered plugins was refused.
// It is false for any other error, and for a refusal that carries no reason.
func AsIngesterPluginError(err error) (pe types.IngesterPluginError, ok bool) {
	ce, ok := errors.AsType[*ClientError](err)
	if !ok {
		return pe, false
	}
	if json.Unmarshal([]byte(ce.ErrorBody), &pe, jsoncompat.Opts) != nil || pe.Reason == "" {
		return types.IngesterPluginError{}, false
	}
	return pe, true
}

// ListIngesterPlugins lists the delivered plugins, one for each kind.
func (c *Client) ListIngesterPlugins(opts types.QueryOptions) (types.IngesterPluginListResponse, error) {
	return c.post[types.QueryOptions, types.IngesterPluginListResponse](LIST_INGESTER_PLUGINS_URL, &opts)
}

// GetIngesterPlugin returns the delivered plugin of a kind: which version is enabled and who it is offered to.
func (c *Client) GetIngesterPlugin(kind string) (p types.IngesterPlugin, err error) {
	u, err := idURL(INGESTER_PLUGINS_KIND_URL, kind)
	if err != nil {
		return p, err
	}
	return c.get[types.IngesterPlugin](u)
}

// UpdateIngesterPlugin changes which version of a plugin is enabled, or which credentials it is offered to.
// Enabling another version upgrades or rolls back every ingester that runs the plugin.
func (c *Client) UpdateIngesterPlugin(kind string, patch types.IngesterPluginPatch) (p types.IngesterPlugin, err error) {
	u, err := idURL(INGESTER_PLUGINS_KIND_URL, kind)
	if err != nil {
		return p, err
	}
	return c.patch[types.IngesterPluginPatch, types.IngesterPlugin](u, patch)
}

// DeleteIngesterPlugin deletes a plugin and every version of it.
// It is refused while runners depend on the plugin, unless deleteRunners is true, which deletes those runners too.
func (c *Client) DeleteIngesterPlugin(kind string, deleteRunners bool) error {
	u, err := idURL(INGESTER_PLUGINS_KIND_URL, kind)
	if err != nil {
		return err
	}
	var params []urlParam
	if deleteRunners {
		params = append(params, urlParam{queryparams.DeleteRunners, "true"})
	}
	return c.delete(u, params...)
}

// ListIngesterPluginVersions lists the stored plugin versions. Filter on Kind for one plugin's.
func (c *Client) ListIngesterPluginVersions(opts types.QueryOptions) (types.IngesterPluginVersionListResponse, error) {
	return c.post[types.QueryOptions, types.IngesterPluginVersionListResponse](LIST_INGESTER_PLUGIN_VERSIONS_URL, &opts)
}

// GetIngesterPluginVersion returns one stored plugin version by its digest.
func (c *Client) GetIngesterPluginVersion(digest string) (pv types.IngesterPluginVersion, err error) {
	u, err := idURL(INGESTER_PLUGIN_VERSIONS_DIGEST_URL, digest)
	if err != nil {
		return pv, err
	}
	return c.get[types.IngesterPluginVersion](u)
}

// UploadIngesterPluginVersion stores a .gwplugin archive. Nothing runs it until it is enabled.
// Uploading a version that is already stored returns it, and adds the archive's signature if it had none.
func (c *Client) UploadIngesterPluginVersion(archive []byte) (pv types.IngesterPluginVersion, err error) {
	if c.state != STATE_AUTHED {
		return pv, ErrNoLogin
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile(ingesterPluginPart, `plugin.gwplugin`)
	if err != nil {
		return pv, err
	}
	if _, err = part.Write(archive); err != nil {
		return pv, err
	}
	if err = mw.Close(); err != nil {
		return pv, err
	}
	resp, err := c.methodRequestURL(http.MethodPost, INGESTER_PLUGIN_VERSIONS_URL, mw.FormDataContentType(), &body)
	if err != nil {
		return pv, err
	}
	defer drainResponse(resp)
	if err = aliasResponseError(c, resp); err != nil {
		return pv, err
	}
	if err = json.UnmarshalRead(resp.Body, &pv, jsoncompat.Opts); err != nil {
		return pv, err
	}
	c.objLog.Log("WEB RECV", INGESTER_PLUGIN_VERSIONS_URL, pv)
	return pv, nil
}

// GetIngesterPluginManifest returns a version's manifest exactly as it was uploaded.
// It says what the plugin may do: the hosts it may call, the tags it may write and what it is configured with.
func (c *Client) GetIngesterPluginManifest(digest string) ([]byte, error) {
	return c.ingesterPluginBytes(INGESTER_PLUGIN_VERSIONS_DIGEST_MANIFEST, digest)
}

// GetIngesterPluginLicense returns the text of a version's license exactly as it was uploaded.
func (c *Client) GetIngesterPluginLicense(digest string) ([]byte, error) {
	return c.ingesterPluginBytes(INGESTER_PLUGIN_VERSIONS_DIGEST_LICENSE, digest)
}

// DownloadIngesterPluginVersion returns a version as a .gwplugin archive.
// Gravwell builds the archive from what it stored, so its bytes can differ from the uploaded one's.
func (c *Client) DownloadIngesterPluginVersion(digest string) ([]byte, error) {
	return c.ingesterPluginBytes(INGESTER_PLUGIN_VERSIONS_DIGEST_CONTENT, digest)
}

func (c *Client) ingesterPluginBytes(format, digest string) ([]byte, error) {
	u, err := idURL(format, digest)
	if err != nil {
		return nil, err
	}
	rc, err := c.requestReader(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// DeleteIngesterPluginVersion deletes one stored version.
// The enabled version is refused, and so is a plugin's last version: delete the plugin instead.
// A version that an ingester still runs is refused unless force is true: deleting it stops that ingester's runners of the kind.
func (c *Client) DeleteIngesterPluginVersion(digest string, force bool) error {
	u, err := idURL(INGESTER_PLUGIN_VERSIONS_DIGEST_URL, digest)
	if err != nil {
		return err
	}
	var params []urlParam
	if force {
		params = append(params, urlParam{queryparams.Force, "true"})
	}
	return c.delete(u, params...)
}
