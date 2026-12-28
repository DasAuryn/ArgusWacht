// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

//go:build !linux

package main

func dockerGrant(string) bool { return false }
