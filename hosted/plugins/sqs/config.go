/*************************************************************************
 * Copyright 2026 Gravwell, Inc. All rights reserved.
 * Contact: <legal@gravwell.io>
 *
 * This software may be modified and distributed under the terms of the
 * BSD 2-clause license. See the LICENSE file for details.
 **************************************************************************/

package sqs

import (
	"errors"
	"fmt"

	"github.com/gravwell/gravwell/v4/hosted"
	"github.com/gravwell/gravwell/v4/ingest/entry"
	"github.com/gravwell/gravwell/v4/sqs_common"
)

const (
	Name    string = `sqs`
	ID      string = `sqs.ingesters.gravwell.io`
	Version string = `1.0.0`
	// Description is one sentence on what this ingester collects, shown next to its name
	// wherever a kind is offered for configuration.
	Description            string = `Reads messages from an Amazon SQS queue and ingests each message as an entry.`
	defaultIngesterUUIDStr string = "dc482963-7190-4014-8f7f-cdcbe8361bff"
)

type Config struct {
	hosted.BaseConfig
	hosted.SingleTagConfig
	Queue_URL string `dynamic:"required"`
	Region    string `dynamic:"required"`
	Endpoint  string
	// Credentials_Type is static, environment or ec2role.  The last two use the AWS
	// identity of the host the ingester runs on, so the choice is local: a configuration
	// arriving from a webserver cannot set it, and so can only ever read a queue with the
	// static key it supplies itself.  Otherwise whoever configures runners could read,
	// and by reading delete from, any queue this host's role or environment can reach.
	Credentials_Type string `dynamic:"local"`
	// AKID and Secret are needed for static credentials, which is the only kind a remote
	// configuration can use, so that is what the prototype says.  Verify is what decides
	// for a config file, where environment and ec2role need neither.
	AKID              string `dynamic:"required"`
	Secret            string `json:"-" dynamic:"secret,required"` // DO NOT send this when marshalling
	Ignore_Timestamps bool
}

func (c *Config) Verify() error {
	c.ApplyDefaultIngesterUUID(defaultIngesterUUIDStr)

	if c.Queue_URL == "" {
		return errors.New("Queue-URL not specified")
	}
	if c.Region == "" {
		return errors.New("Region not specified")
	}
	if _, err := sqs_common.GetCredentials(c.Credentials_Type, c.AKID, c.Secret); err != nil {
		return fmt.Errorf("invalid credentials: %w", err)
	}
	if err := c.BaseConfig.Verify(); err != nil {
		return err
	}
	// last, so the tags checked are the ones this config will really write to
	return hosted.VerifyTags(c)
}

func (c *Config) Tags() []string {
	return []string{c.ResolveTag(entry.DefaultTagName)}
}
