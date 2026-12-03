package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"

	"github.com/tidwall/gjson"
)

// Parse json to gjson object
func parseJSON(data string) (gjson.Result, error) {
	if !gjson.Valid(data) {
		return gjson.Result{}, errors.New("invalid JSON")
	}
	return gjson.Get(data, "nftables"), nil
}

// Reading fake nftables json
func readFakeNFTables(opts options) (gjson.Result, error) {
	slog.Debug("read fake nftables data from json", "path", opts.Nft.FakeNftJSON)
	jsonFile, err := os.ReadFile(opts.Nft.FakeNftJSON)
	if err != nil {
		return gjson.Result{}, fmt.Errorf("fake nftables data reading error: %w", err)
	}
	return parseJSON(string(jsonFile))
}

// Get json from nftables and parse it. With tables configured only those are
// listed, so other tables (e.g. large ones managed by libvirt) are never read.
func readNFTables(opts options) (gjson.Result, error) {
	slog.Debug("collecting nftables counters...")
	if len(opts.Nft.Tables) == 0 {
		out, err := runNft(opts, "list", "ruleset")
		if err != nil {
			return gjson.Result{}, err
		}
		return parseJSON(out)
	}
	var outputs []string
	for _, table := range opts.Nft.Tables {
		out, err := runNft(opts, "list", "table", table.Family, table.Name)
		if err != nil {
			return gjson.Result{}, err
		}
		outputs = append(outputs, out)
	}
	return mergeJSON(outputs)
}

// Run nft with json and terse output
func runNft(opts options, args ...string) (string, error) {
	out, err := exec.Command(opts.Nft.NFTLocation, append([]string{"-j", "-t"}, args...)...).Output()
	if err != nil {
		return "", fmt.Errorf("nftables reading error: %w", err)
	}
	return string(out), nil
}

// Join the "nftables" arrays of several nft json outputs into one
func mergeJSON(outputs []string) (gjson.Result, error) {
	var elements []string
	for _, out := range outputs {
		parsed, err := parseJSON(out)
		if err != nil {
			return gjson.Result{}, err
		}
		for _, element := range parsed.Array() {
			elements = append(elements, element.Raw)
		}
	}
	return parseJSON(`{"nftables": [` + strings.Join(elements, ",") + `]}`)
}

// Select json source and parse
func readData(opts options) (gjson.Result, error) {
	if _, err := os.Stat(opts.Nft.FakeNftJSON); err == nil {
		return readFakeNFTables(opts)
	}
	return readNFTables(opts)
}
