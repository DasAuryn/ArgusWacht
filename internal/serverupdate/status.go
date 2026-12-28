// Copyright (c) 2026 Smart PSA GmbH
// SPDX-License-Identifier: MIT

// Package serverupdate provides operator-approved native server updates.
package serverupdate

type Status struct {
	Current   string `json:"current"`
	Available string `json:"available"`
	Checked   string `json:"checked"`
	Checking  bool   `json:"checking"`
	Pending   bool   `json:"pending"`
	Error     string `json:"error"`
	Result    string `json:"result"`
}
