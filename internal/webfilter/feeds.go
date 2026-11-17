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
		"hqporner.com", "eporner.com", "xhamster.com", "daftsex.com", "rule34.xxx",
		"tnaflix.com", "thumbzilla.com", "heavy-r.com", "motherless.com", "nuvid.com",
	},
	"gambling": {
		"bet365.com", "bet365.gr", "stoiximan.gr", "pamestoixima.gr", "bwin.com",
		"bwin.gr", "novibet.gr", "betsson.gr", "betfair.com", "pokerstars.com",
		"pokerstars.gr", "williamhill.com", "888casino.com", "888poker.com", "unibet.com",
		"draftkings.com", "fanduel.com", "stake.com", "roobet.com", "betano.com",
		"parimatch.com", "1xbet.com", "22bet.com", "gg.bet", "netbet.gr",
		"fonbet.gr", "winmasters.gr", "n1casino.gr", "opap.gr", "opaponline.gr",
		"casinoly.com", "spinanga.com", "rabona.com", "slotspalace.com", "nomini.com",
	},
	"social_media": {
		"tiktok.com", "tiktokcdn.com", "musical.ly", "byteoversea.com", "ibytedtos.com",
		"facebook.com", "fbcdn.net", "facebook.net", "instagram.com", "cdninstagram.com",
		"threads.net", "twitter.com", "x.com", "twimg.com", "t.co", "snapchat.com", "sc-cdn.net",
		"reddit.com", "redditmedia.com", "redditstatic.com", "pinterest.com", "pinimg.com",
		"tumblr.com", "vk.com", "weibo.com", "badoo.com", "tinder.com", "tinderstatic.com",
		"discord.com", "discordapp.com", "discordapp.net", "telegram.org", "t.me",
		"linkedin.com", "licdn.com", "bereal.com", "bereal.network", "mastodon.social",
		"bsky.app", "bsky.social", "clubhouse.com", "quora.com",
	},
	"streaming": {
		"netflix.com", "nflxext.com", "nflxvideo.net", "nflximg.net", "nflxso.net",
		"youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "youtube-nocookie.com",
		"twitch.tv", "ttvnw.net", "jtvnw.net", "disneyplus.com", "disney-plus.net", "bamgrid.com",
		"hulu.com", "hbomax.com", "max.com", "spotify.com", "scdn.co", "spoti.fi",
		"dailymotion.com", "vimeo.com", "vimeocdn.com", "deezer.com", "soundcloud.com", "sndcdn.com",
		"primevideo.com", "amazonvideo.com", "aiv-cdn.net", "crunchyroll.com", "vrv.co",
		"peacocktv.com", "paramountplus.com", "apple.tv", "tv.apple.com", "ertflix.gr",
		"cosmotetvott.gr", "novago.gr", "eon.tv",
	},
	"gaming": {
		"steampowered.com", "steamcommunity.com", "steamstatic.com", "valvesoftware.com", "steamserver.net",
		"roblox.com", "rbxcdn.com", "roblox.cn", "epicgames.com", "unrealengine.com", "fortnite.com",
		"riotgames.com", "leagueoflegends.com", "valorantesports.com", "playvalorant.com", "riotcdn.net",
		"blizzard.com", "battle.net", "blz-contentstack.com", "ea.com", "origin.com", "electronicarts.com",
		"playstation.com", "sonyentertainmentnetwork.com", "playstation.net", "xbox.com", "xboxlive.com",
		"xboxservices.com", "nintendo.com", "nintendo.net", "ubisoft.com", "ubi.com", "uplay.com",
		"minecraft.net", "mojang.com", "gog.com", "itch.io", "supercell.com", "brawlstars.com",
	},
	"malware": {
		"malware-traffic-analysis.net", "vxvault.net", "tracker.h3x.eu",
		"coinhive.com", "crypto-loot.com", "jsecoin.com", "webminepool.com",
		"miner.pr0gramm.com", "monerominer.rocks", "authedmine.com",
	},
	"ads_trackers": {
		"doubleclick.net", "googleadservices.com", "googlesyndication.com",
		"adservice.google.com", "adnxs.com", "advertising.com", "adroll.com",
		"criteo.com", "criteo.net", "taboola.com", "outbrain.com",
		"scorecardresearch.com", "hotjar.com", "quantserve.com",
		"popads.net", "propellerads.com", "mgid.com", "revcontent.com",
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
	buf := make([]byte, 1024*1024)
	scanner.Buffer(buf, 10*1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		// Some lists have IP domain or just domain
		fields := strings.Fields(line)
		if len(fields) > 1 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1") {
			line = fields[1]
		}
		d := normalizeDomain(line)
		if d != "" && !strings.Contains(d, " ") && strings.Contains(d, ".") {
			domains = append(domains, d)
		}
	}
	return domains, scanner.Err()
}

// DownloadFeeds fetches domain blocklists from multiple remote URLs, merges & deduplicates them, and updates the category file
func DownloadFeeds(categoryID string, feedURLs []string) (int, error) {
	if len(feedURLs) == 0 {
		return 0, nil
	}

	client := &http.Client{Timeout: 60 * time.Second}
	tmpFile := filepath.Join(CategoriesDir, categoryID+".txt.tmp")
	out, err := os.Create(tmpFile)
	if err != nil {
		return 0, err
	}
	defer out.Close()

	w := bufio.NewWriter(out)
	seen := make(map[string]struct{})
	totalCount := 0

	// Also always include our rich built-in starter domains so critical domains are never lost
	if starters, ok := DefaultStarterDomains[categoryID]; ok {
		for _, s := range starters {
			d := normalizeDomain(s)
			if d != "" && !strings.Contains(d, " ") && strings.Contains(d, ".") {
				if _, exists := seen[d]; !exists {
					seen[d] = struct{}{}
					_, _ = w.WriteString(d + "\n")
					totalCount++
				}
			}
		}
	}

	for _, feedURL := range feedURLs {
		resp, err := client.Get(feedURL)
		if err != nil {
			log.Printf("[WebFilter] Failed to fetch feed %s for category %s: %v", feedURL, categoryID, err)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			log.Printf("[WebFilter] Feed %s returned HTTP %d for category %s", feedURL, resp.StatusCode, categoryID)
			continue
		}

		scanner := bufio.NewScanner(resp.Body)
		buf := make([]byte, 1024*1024)
		scanner.Buffer(buf, 10*1024*1024)

		feedCount := 0
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, ";") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1") {
				line = fields[1]
			}
			d := normalizeDomain(line)
			if d != "" && !strings.Contains(d, " ") && strings.Contains(d, ".") {
				if _, exists := seen[d]; !exists {
					seen[d] = struct{}{}
					_, _ = w.WriteString(d + "\n")
					totalCount++
					feedCount++
				}
			}
		}
		resp.Body.Close()
		log.Printf("[WebFilter] Loaded %d unique domains from %s for %s", feedCount, feedURL, categoryID)
	}

	_ = w.Flush()
	_ = out.Close()

	if totalCount > 0 {
		destFile := filepath.Join(CategoriesDir, categoryID+".txt")
		_ = os.Rename(tmpFile, destFile)
		log.Printf("[WebFilter] Successfully updated category %s with total %d unique domains", categoryID, totalCount)
		return totalCount, nil
	} else {
		_ = os.Remove(tmpFile)
		return 0, fmt.Errorf("no domains downloaded for category %s", categoryID)
	}
}

// DownloadFeed is a backwards-compatible single feed wrapper
func DownloadFeed(categoryID string, feedURL string) (int, error) {
	return DownloadFeeds(categoryID, []string{feedURL})
}

// FeedDefinition describes a category and its curated remote sources
type FeedDefinition struct {
	CategoryID   string
	CategoryName string
	Icon         string
	Sources      []FeedSourceDef
}

// FeedSourceDef defines a single remote threat feed
type FeedSourceDef struct {
	Name string
	URL  string
}

// DefaultCategoryFeeds lists all curated feeds for the 7 standard categories
var DefaultCategoryFeeds = []FeedDefinition{
	{
		CategoryID:   "malware",
		CategoryName: "Malware & Phishing",
		Icon:         "🛡️",
		Sources: []FeedSourceDef{
			{Name: "HaGeZi Threat Intelligence (TIF Medium)", URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium.txt"},
			{Name: "Phishing Army (Extended Feed)", URL: "https://phishing.army/download/phishing_army_blocklist_extended.txt"},
			{Name: "BlocklistProject Phishing", URL: "https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt"},
		},
	},
	{
		CategoryID:   "adult",
		CategoryName: "Adult & Pornography",
		Icon:         "🔞",
		Sources: []FeedSourceDef{
			{Name: "BlocklistProject Porn List", URL: "https://raw.githubusercontent.com/blocklistproject/Lists/master/porn.txt"},
		},
	},
	{
		CategoryID:   "gambling",
		CategoryName: "Gambling & Betting",
		Icon:         "🎲",
		Sources: []FeedSourceDef{
			{Name: "BlocklistProject Gambling List", URL: "https://raw.githubusercontent.com/blocklistproject/Lists/master/gambling.txt"},
			{Name: "UT1 Toulouse University Gambling", URL: "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/gambling/domains"},
		},
	},
	{
		CategoryID:   "ads_trackers",
		CategoryName: "Ads & Tracking",
		Icon:         "📢",
		Sources: []FeedSourceDef{
			{Name: "StevenBlack Unified Hosts", URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"},
		},
	},
	{
		CategoryID:   "social_media",
		CategoryName: "Social Media & Networks",
		Icon:         "📱",
		Sources: []FeedSourceDef{
			{Name: "UT1 Toulouse Social Networks", URL: "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/social_networks/domains"},
		},
	},
	{
		CategoryID:   "gaming",
		CategoryName: "Online Gaming",
		Icon:         "🎮",
		Sources: []FeedSourceDef{
			{Name: "UT1 Toulouse University Games", URL: "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/games/domains"},
		},
	},
	{
		CategoryID:   "streaming",
		CategoryName: "Streaming & Video",
		Icon:         "🎬",
		Sources: []FeedSourceDef{
			{Name: "UT1 Toulouse University Audio-Video", URL: "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/audio-video/domains"},
		},
	},
}

// DownloadSourceStream streams a single remote blocklist, deduplicates against seen, and appends to w
func DownloadSourceStream(w *bufio.Writer, seen map[string]struct{}, feedURL string) (int, error) {
	client := &http.Client{Timeout: 90 * time.Second}
	req, err := http.NewRequest("GET", feedURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "DebTik-WebFilter/1.0 (+https://debtik.local)")

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("fetching %s: %w", feedURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d from %s", resp.StatusCode, feedURL)
	}

	scanner := bufio.NewScanner(resp.Body)
	buf := make([]byte, 1024*1024)
	scanner.Buffer(buf, 10*1024*1024)

	added := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1") {
			line = fields[1]
		}
		d := normalizeDomain(line)
		if d != "" && !strings.Contains(d, " ") && strings.Contains(d, ".") {
			if _, exists := seen[d]; !exists {
				seen[d] = struct{}{}
				_, _ = w.WriteString(d + "\n")
				added++
			}
		}
	}
	return added, scanner.Err()
}

// DownloadSingleFeed downloads a single remote blocklist and extracts clean, deduplicated domains
func DownloadSingleFeed(feedURL string) ([]string, error) {
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Get(feedURL)
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", feedURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, feedURL)
	}

	scanner := bufio.NewScanner(resp.Body)
	buf := make([]byte, 1024*1024)
	scanner.Buffer(buf, 10*1024*1024)

	var domains []string
	seen := make(map[string]struct{})
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1") {
			line = fields[1]
		}
		d := normalizeDomain(line)
		if d != "" && !strings.Contains(d, " ") && strings.Contains(d, ".") {
			if _, exists := seen[d]; !exists {
				seen[d] = struct{}{}
				domains = append(domains, d)
			}
		}
	}
	return domains, scanner.Err()
}

// filterOverlappingDomains removes domains classified by an exclusion list,
// including subdomains. UT1's broad games list includes gambling sites.
func filterOverlappingDomains(path string, exclusions []string) (int, error) {
	excluded := make(map[string]struct{}, len(exclusions))
	for _, d := range exclusions {
		excluded[normalizeDomain(d)] = struct{}{}
	}
	in, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	temp := path + ".filtered"
	out, err := os.Create(temp)
	if err != nil {
		return 0, err
	}
	writer := bufio.NewWriter(out)
	scan := bufio.NewScanner(in)
	count := 0
	for scan.Scan() {
		domain := strings.TrimSpace(scan.Text())
		match := false
		for part := domain; part != ""; {
			if _, ok := excluded[part]; ok {
				match = true
				break
			}
			i := strings.IndexByte(part, '.')
			if i < 0 {
				break
			}
			part = part[i+1:]
		}
		if !match {
			if _, err = writer.WriteString(domain + "\n"); err != nil {
				break
			}
			count++
		}
	}
	if err == nil {
		err = scan.Err()
	}
	if e := writer.Flush(); err == nil {
		err = e
	}
	if e := out.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(temp)
		return 0, err
	}
	if err = os.Rename(temp, path); err != nil {
		os.Remove(temp)
		return 0, err
	}
	return count, nil
}
