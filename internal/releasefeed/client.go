// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

// Package releasefeed limits outbound requests for server and client updates.
package releasefeed

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

const (
	repository = "Smart-PSA-GmbH/ArgusWacht"
	FeedURL    = "https://api.github.com/repos/" + repository + "/releases?per_page=30"
	AssetBase  = "https://github.com/" + repository + "/releases/download/"
)

var invalidRelease = errors.New("Ungültige Antwort beim Abruf des Release-Pakets")

type Client struct{ *http.Client }

func NewClient() *Client {
	return &Client{&http.Client{Timeout: 3 * time.Minute, CheckRedirect: githubRedirect, Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, DisableCompression: true, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second, IdleConnTimeout: 30 * time.Second,
	}}}
}

func githubRedirect(req *http.Request, via []*http.Request) error {
	if len(via) < 4 && req.URL.Scheme == "https" && req.URL.User == nil {
		switch req.URL.Host {
		case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
			return nil
		}
	}
	return http.ErrUseLastResponse
}

func (c *Client) Get(ctx context.Context, url string, limit int64) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ArgusWacht-Server-Update")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || resp.ContentLength > limit {
		resp.Body.Close()
		return nil, invalidRelease
	}
	return resp.Body, nil
}

func (c *Client) Metadata(ctx context.Context, url string, limit int64) ([]byte, error) {
	body, err := c.Get(ctx, url, limit)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, invalidRelease
	}
	return data, nil
}
