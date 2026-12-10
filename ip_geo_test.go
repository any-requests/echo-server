package main

import (
	"strconv"
	"testing"
)

func TestCountryName(t *testing.T) {
	cases := map[string]string{
		"US": "United States",
		"us": "United States",
		"CN": "China",
		"GB": "United Kingdom",
		"HK": "Hong Kong",
		"TW": "Taiwan",
		"ZZ": "",
		"":   "",
	}
	for code, want := range cases {
		if got := countryName(code); got != want {
			t.Errorf("countryName(%q) = %q, want %q", code, got, want)
		}
	}
}

func TestGeoDataToIPInfo_CarriesAnycast(t *testing.T) {
	yes := true
	info := geoDataToIPInfo("8.8.8.8", &geoData{
		IP: "8.8.8.8", Country: "United States", CountryCode: "US",
		Anycast: &yes, Source: "ipinfo",
	}, "datacenter")
	if info.Anycast == nil || !*info.Anycast {
		t.Fatalf("anycast not copied: %+v", info.Anycast)
	}
	if info.GeoSource != "ipinfo" {
		t.Fatalf("geo_source = %q", info.GeoSource)
	}
}

func TestInfoHasLookupData(t *testing.T) {
	if infoHasLookupData(&IPInfo{IP: "1.2.3.4", ConnectionType: "unknown", GeoSource: "local"}) {
		t.Fatal("a local baseline must not count as provider data")
	}
	if !infoHasLookupData(&IPInfo{CountryCode: "US"}) {
		t.Fatal("a country code must count as provider data")
	}
	no := false
	if !infoHasLookupData(&IPInfo{Anycast: &no}) {
		t.Fatal("an explicit anycast=false still counts as provider data")
	}
}

// A cache refresh of an IP that already has an entry must replace it in place
// rather than append a second FIFO slot: duplicates filled the 4096-slot FIFO
// and evicted still-valid entries early.
func TestGeoCacheRefreshDoesNotDuplicate(t *testing.T) {
	resetGeoCache()
	info := &IPInfo{IP: "203.0.113.9", Country: "Testland"}
	geoCachePut("203.0.113.9", info)
	geoCachePut("203.0.113.9", info) // refresh (expiry / nocache path)
	geoCache.Lock()
	orderLen, mapHasKey := len(geoCache.order), geoCache.m["203.0.113.9"].info != nil
	geoCache.Unlock()
	if orderLen != 1 {
		t.Fatalf("order holds %d slots for one IP, want 1", orderLen)
	}
	if !mapHasKey {
		t.Fatal("the refreshed entry disappeared from the map")
	}
}

// A refreshed entry must not be the next eviction victim. The cache used to
// append a duplicate slot on refresh, so eviction could delete a key that had
// just been re-fetched while keeping older, expired ones.
func TestGeoCacheRefreshIsNotEvictedNext(t *testing.T) {
	resetGeoCache()
	ip := func(i int) string { return "10.0." + strconv.Itoa(i/256%256) + "." + strconv.Itoa(i%256) }
	for i := 0; i < geoCacheMax; i++ {
		geoCachePut(ip(i), &IPInfo{IP: ip(i), Country: "X"})
	}
	geoCachePut(ip(0), &IPInfo{IP: ip(0), Country: "fresh"})
	geoCachePut("9.9.9.9", &IPInfo{IP: "9.9.9.9", Country: "new"})
	if geoCacheGet(ip(0)) == nil {
		t.Fatal("the refreshed entry was evicted on the very next put")
	}
	geoCache.Lock()
	order, mapped := len(geoCache.order), len(geoCache.m)
	geoCache.Unlock()
	if order != mapped {
		t.Fatalf("order holds %d slots for %d entries", order, mapped)
	}
}
