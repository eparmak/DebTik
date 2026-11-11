package webfilter

import (
	"bufio"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const CategoriesDir = "/etc/debtik/webfilter/categories"

var BuiltinCategories = []CategoryInfo{
	{
		ID:          "adult",
		Name:        "Adult & Pornography",
		Description: "Sexually explicit content, adult dating, adult video sites",
		Icon:        "🔞",
	},
	{
		ID:          "gambling",
		Name:        "Gambling & Betting",
		Description: "Online casinos, sports betting, poker, lotteries",
		Icon:        "🎲",
	},
	{
		ID:          "social_media",
		Name:        "Social Media & Networks",
		Description: "TikTok, Facebook, Instagram, Twitter/X, Snapchat, Reddit, Pinterest",
		Icon:        "📱",
	},
	{
		ID:          "streaming",
		Name:        "Streaming & Video",
		Description: "Netflix, YouTube, Twitch, Disney+, Spotify, Hulu, Prime Video",
		Icon:        "🎬",
	},
	{
		ID:          "gaming",
		Name:        "Online Gaming",
		Description: "Steam, Roblox, Epic Games, Riot Games, Blizzard, EA, PlayStation, Xbox",
		Icon:        "🎮",
	},
	{
		ID:          "malware",
		Name:        "Malware & Phishing",
		Description: "Malicious domains, phishing sites, cryptomining pools, botnets",
		Icon:        "🛡️",
	},
	{
		ID:          "ads_trackers",
		Name:        "Ads & Tracking",
		Description: "Ad networks, analytics telemetry, user profiling beacons",
		Icon:        "📢",
	},
}

// Starter domains for built-in categories
var DefaultStarterDomains = map[string][]string{
	"adult": {
		"pornhub.com", "xvideos.com", "xnxx.com", "redtube.com", "youporn.com",
		"chaturbate.com", "onlyfans.com", "stripchat.com", "cam4.com", "bongacams.com",
		"livejasmin.com", "spankbang.com", "tube8.com", "beeg.com", "brazzers.com",
		"adultfriendfinder.com", "ashley-madison.com", "fapello.com", "coomer.party",
	},
	"gambling": {
		"bet365.com", "bet365.gr", "stoiximan.gr", "pamestoixima.gr", "bwin.com",
		"bwin.gr", "novibet.gr", "betsson.gr", "betfair.com", "pokerstars.com",
		"pokerstars.gr", "williamhill.com", "888casino.com", "888poker.com", "unibet.com",
		"draftkings.com", "fanduel.com", "stake.com", "roobet.com", "betano.com",
		"parimatch.com", "1xbet.com", "22bet.com", "gg.bet",
	},
	"social_media": {
		"tiktok.com", "tiktokcdn.com", "musical.ly", "byteoversea.com",
		"facebook.com", "fbcdn.net", "instagram.com", "cdninstagram.com",
		"threads.net", "twitter.com", "x.com", "twimg.com", "snapchat.com",
		"reddit.com", "redditmedia.com", "redditstatic.com", "pinterest.com",
		"tumblr.com", "vk.com", "weibo.com", "badoo.com", "tinder.com",
	},
	"streaming": {
		"netflix.com", "nflxext.com", "nflxvideo.net", "nflximg.net",
		"youtube.com", "googlevideo.com", "ytimg.com", "youtu.be",
		"twitch.tv", "ttvnw.net", "jtvnw.net", "disneyplus.com", "disney-plus.net",
		"hulu.com", "hbomax.com", "max.com", "spotify.com", "scdn.co",
		"dailymotion.com", "vimeo.com", "deezer.com", "soundcloud.com",
	},
	"gaming": {
		"steampowered.com", "steamcommunity.com", "steamstatic.com", "valvesoftware.com",
		"roblox.com", "rbxcdn.com", "epicgames.com", "unrealengine.com",
		"riotgames.com", "leagueoflegends.com", "valorantesports.com",
		"blizzard.com", "battle.net", "ea.com", "origin.com",
		"playstation.com", "sonyentertainmentnetwork.com", "xbox.com", "xboxlive.com",
	},
	"malware": {
		"malware-traffic-analysis.net", "vxvault.net", "tracker.h3x.eu",
		"coinhive.com", "crypto-loot.com", "jsecoin.com", "webminepool.com",
		"doh.cleanbrowsing.org", "dns.quad9.net", // optionally filtered if strict
	},
	"ads_trackers": {
		"doubleclick.net", "googleadservices.com", "googlesyndication.com",
		"adservice.google.com", "adnxs.com", "advertising.com", "adroll.com",
		"criteo.com", "criteo.net", "taboola.com", "outbrain.com",
		"scorecardresearch.com", "hotjar.com", "quantserve.com",
	},
}

// EnsureCategoryFiles creates default category domain files if they don't already exist
func EnsureCategoryFiles() error {
	if err := os.MkdirAll(CategoriesDir, 0755); err != nil {
		return err
	}

	for catID, domains := range DefaultStarterDomains {
		filePath := filepath.Join(CategoriesDir, catID+".txt")
		if _, err := os.Stat(filePath); os.IsNotExist(err) {
			content := strings.Join(domains, "\n") + "\n"
			_ = os.WriteFile(filePath, []byte(content), 0644)
		}
	}
	return nil
}

// LoadCategoryDomains loads all domains from a category file
func LoadCategoryDomains(categoryID string) ([]string, error) {
	filePath := filepath.Join(CategoriesDir, categoryID+".txt")
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var domains []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Some lists have IP domain or just domain
		fields := strings.Fields(line)
		if len(fields) > 1 {
			line = fields[1]
		}
		d := normalizeDomain(line)
		if d != "" {
			domains = append(domains, d)
		}
	}
	return domains, scanner.Err()
}

// DownloadFeed fetches a domain blocklist from a remote URL and updates the category file
func DownloadFeed(categoryID string, feedURL string) (int, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(feedURL)
	if err != nil {
		return 0, fmt.Errorf("fetching feed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("feed server returned HTTP %d", resp.StatusCode)
	}

	tmpFile := filepath.Join(CategoriesDir, categoryID+".txt.tmp")
	out, err := os.Create(tmpFile)
	if err != nil {
		return 0, err
	}
	defer out.Close()

	count := 0
	scanner := bufio.NewScanner(resp.Body)
	w := bufio.NewWriter(out)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1") {
			line = fields[1]
		}
		d := normalizeDomain(line)
		if d != "" && !strings.Contains(d, " ") {
			_, _ = w.WriteString(d + "\n")
			count++
		}
	}
	_ = w.Flush()

	destFile := filepath.Join(CategoriesDir, categoryID+".txt")
	_ = os.Rename(tmpFile, destFile)
	log.Printf("[WebFilter] Successfully updated category %s with %d domains from %s", categoryID, count, feedURL)
	return count, nil
}
