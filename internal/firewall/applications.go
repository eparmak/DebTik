package firewall

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const ApplicationsConfigFile = "/etc/debtik/firewall_applications.json"

// Application represents an identifiable network application or service
type Application struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Group       string   `json:"group"`        // e.g. "social_media", "streaming", "messaging", "gaming", "p2p", "remote_access", "ai"
	Category    string   `json:"category"`     // Human friendly category name
	Description string   `json:"description"`
	ASNs        []int    `json:"asns,omitempty"`
	Subnets     []string `json:"subnets"`      // CIDR blocks (e.g. "91.108.4.0/22")
	Ports       []string `json:"ports,omitempty"` // e.g. "tcp:443", "udp:3478"
	Protocols   []string `json:"protocols,omitempty"`
	Custom      bool     `json:"custom"`
	Enabled     bool     `json:"enabled"`
}

// ApplicationGroup aggregates multiple applications together for policy rules
type ApplicationGroup struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	AppIDs      []string `json:"app_ids"`
	Custom      bool     `json:"custom"`
}

type ApplicationsData struct {
	Applications []Application      `json:"applications"`
	Groups       []ApplicationGroup `json:"groups"`
}

// Built-in Enterprise Application Catalog with official ASNs & IP subnets
var BuiltinApplications = []Application{
	// ==================== AI & Machine Learning ====================
	{
		ID:          "chatgpt",
		Name:        "ChatGPT / OpenAI",
		Group:       "ai",
		Category:    "AI & Productivity",
		Description: "OpenAI ChatGPT, Sora and Developer API Endpoints",
		ASNs:        []int{398324, 13335},
		Subnets: []string{
			"24.199.123.0/24", "172.64.0.0/13", "104.18.0.0/16", "104.24.0.0/14",
		},
		Ports:   []string{"tcp:443"},
		Enabled: true,
	},
	{
		ID:          "claude",
		Name:        "Anthropic Claude",
		Group:       "ai",
		Category:    "AI & Productivity",
		Description: "Anthropic Claude AI Assistant and API Infrastructure",
		ASNs:        []int{13335, 16509},
		Subnets: []string{
			"160.79.104.0/23", "104.18.0.0/16", "172.64.0.0/13",
		},
		Ports:   []string{"tcp:443"},
		Enabled: true,
	},
	{
		ID:          "gemini",
		Name:        "Google Gemini",
		Group:       "ai",
		Category:    "AI & Productivity",
		Description: "Google Gemini AI, Bard and DeepMind API Endpoints",
		ASNs:        []int{15169},
		Subnets: []string{
			"142.250.0.0/16", "172.217.0.0/16", "216.58.192.0/19", "173.194.0.0/16",
		},
		Ports:   []string{"tcp:443", "udp:443"},
		Enabled: true,
	},
	{
		ID:          "copilot",
		Name:        "Microsoft Copilot",
		Group:       "ai",
		Category:    "AI & Productivity",
		Description: "Microsoft Copilot, GitHub Copilot and Azure OpenAI Services",
		ASNs:        []int{8075},
		Subnets: []string{
			"20.0.0.0/11", "40.74.0.0/15", "13.107.0.0/16", "52.160.0.0/11",
		},
		Ports:   []string{"tcp:443"},
		Enabled: true,
	},
	{
		ID:          "perplexity",
		Name:        "Perplexity AI",
		Group:       "ai",
		Category:    "AI & Productivity",
		Description: "Perplexity AI Conversational Search Engine and API",
		ASNs:        []int{13335},
		Subnets: []string{
			"104.18.0.0/16", "172.64.0.0/13",
		},
		Ports:   []string{"tcp:443"},
		Enabled: true,
	},
	{
		ID:          "midjourney",
		Name:        "Midjourney",
		Group:       "ai",
		Category:    "AI & Productivity",
		Description: "Midjourney Generative Image Creation Cloud and Web App",
		ASNs:        []int{19994, 13335},
		Subnets: []string{
			"162.158.0.0/15", "104.16.0.0/13",
		},
		Ports:   []string{"tcp:443"},
		Enabled: true,
	},
	{
		ID:          "huggingface",
		Name:        "Hugging Face",
		Group:       "ai",
		Category:    "AI & Productivity",
		Description: "Hugging Face Model Hub, Spaces and Inference API",
		ASNs:        []int{13335},
		Subnets: []string{
			"104.18.0.0/16", "172.64.0.0/13",
		},
		Ports:   []string{"tcp:443"},
		Enabled: true,
	},

	// ==================== Social Media & Community ====================
	{
		ID:          "meta",
		Name:        "Facebook / Instagram",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "Facebook, Instagram, Messenger and Meta Platforms",
		ASNs:        []int{32934},
		Subnets: []string{
			"157.240.0.0/16", "31.13.64.0/18", "69.171.224.0/19", "66.220.144.0/20",
			"69.63.176.0/20", "129.134.0.0/16", "185.60.216.0/22",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "tiktok",
		Name:        "TikTok",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "TikTok / ByteDance Video Streaming & CDN",
		ASNs:        []int{138699, 396986},
		Subnets: []string{
			"161.117.0.0/16", "143.204.0.0/16", "13.249.0.0/16", "99.84.0.0/16",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "twitter",
		Name:        "X / Twitter",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "X (formerly Twitter) Social Network and Media CDN",
		ASNs:        []int{13414},
		Subnets: []string{
			"104.244.42.0/21", "199.16.156.0/22", "199.59.148.0/22", "199.96.56.0/21",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "reddit",
		Name:        "Reddit",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "Reddit Forums, Media Hosting and Fastly Edge Delivery",
		ASNs:        []int{6461, 13335},
		Subnets: []string{
			"151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/16",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "linkedin",
		Name:        "LinkedIn",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "LinkedIn Professional Network and Media Delivery",
		ASNs:        []int{14413, 8075},
		Subnets: []string{
			"108.174.0.0/20", "144.2.0.0/19", "108.174.8.0/21", "13.107.42.0/24",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "pinterest",
		Name:        "Pinterest",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "Pinterest Visual Discovery Engine and Image CDN",
		ASNs:        []int{14618, 16509},
		Subnets: []string{
			"54.230.0.0/16", "151.101.0.0/16",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "snapchat",
		Name:        "Snapchat",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "Snapchat Messaging, Stories and Lens CDN",
		ASNs:        []int{20940},
		Subnets: []string{
			"142.250.0.0/16", "34.208.0.0/12", "52.84.0.0/15",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "threads",
		Name:        "Threads",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "Meta Threads Text-Based Conversation Platform",
		ASNs:        []int{32934},
		Subnets: []string{
			"157.240.0.0/16", "31.13.64.0/18",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "bluesky",
		Name:        "Bluesky",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "Bluesky Decentralized Social AT Protocol Network",
		ASNs:        []int{13335},
		Subnets: []string{
			"104.18.0.0/16", "172.64.0.0/13",
		},
		Ports:   []string{"tcp:443"},
		Enabled: true,
	},
	{
		ID:          "mastodon",
		Name:        "Mastodon",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "Mastodon Fediverse ActivityPub Decentralized Servers",
		ASNs:        []int{13335},
		Subnets: []string{
			"104.18.0.0/16", "185.199.108.0/22",
		},
		Ports:   []string{"tcp:443"},
		Enabled: true,
	},
	{
		ID:          "vk",
		Name:        "VKontakte / VK",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "VKontakte Social Network and Video CDN",
		ASNs:        []int{47541, 47542},
		Subnets: []string{
			"87.240.128.0/18", "93.186.224.0/20", "95.142.192.0/20", "185.32.248.0/22",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "wechat",
		Name:        "WeChat",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "Tencent WeChat Messaging, Moments and Pay",
		ASNs:        []int{132203, 45090},
		Subnets: []string{
			"101.226.0.0/16", "140.207.0.0/16", "182.254.0.0/16", "203.205.128.0/17",
		},
		Ports:   []string{"tcp:80", "tcp:443", "tcp:8080"},
		Enabled: true,
	},

	// ==================== Messaging & VoIP ====================
	{
		ID:          "telegram",
		Name:        "Telegram",
		Group:       "messaging",
		Category:    "Messaging & VoIP",
		Description: "Telegram Messenger, Voice/Video Calls and MTProto Proxies",
		ASNs:        []int{44907, 62041, 62014, 59930},
		Subnets: []string{
			"91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22", "91.108.16.0/22",
			"91.108.20.0/22", "91.108.56.0/22", "149.154.160.0/20", "149.154.164.0/22",
			"149.154.168.0/22", "149.154.172.0/22", "185.76.151.0/24",
		},
		Ports:   []string{"tcp:443", "tcp:80", "tcp:8443", "udp:443"},
		Enabled: true,
	},
	{
		ID:          "whatsapp",
		Name:        "WhatsApp",
		Group:       "messaging",
		Category:    "Messaging & VoIP",
		Description: "WhatsApp Chats, Voice Calls and Media CDN",
		ASNs:        []int{32934},
		Subnets: []string{
			"157.240.0.0/16", "31.13.64.0/18", "69.171.224.0/19", "179.60.192.0/22",
			"185.60.216.0/22", "204.15.20.0/22", "102.132.96.0/20",
		},
		Ports:   []string{"tcp:443", "tcp:5222", "tcp:5223", "udp:3478", "udp:45395"},
		Enabled: true,
	},
	{
		ID:          "discord",
		Name:        "Discord",
		Group:       "messaging",
		Category:    "Messaging & Voice",
		Description: "Discord Messaging, Voice Channels, and Media CDN",
		ASNs:        []int{19994},
		Subnets: []string{
			"162.158.0.0/15", "66.22.192.0/18", "162.243.0.0/16",
		},
		Ports:   []string{"tcp:443", "udp:50000-65535"},
		Enabled: true,
	},
	{
		ID:          "signal",
		Name:        "Signal",
		Group:       "messaging",
		Category:    "Messaging & VoIP",
		Description: "Signal End-to-End Encrypted Private Messenger",
		ASNs:        []int{16509, 13335},
		Subnets: []string{
			"13.248.212.0/24", "76.223.92.0/24", "104.16.0.0/13",
		},
		Ports:   []string{"tcp:443", "tcp:8443", "udp:3478"},
		Enabled: true,
	},
	{
		ID:          "viber",
		Name:        "Viber",
		Group:       "messaging",
		Category:    "Messaging & VoIP",
		Description: "Rakuten Viber Free Messages, Voice and Video Calls",
		ASNs:        []int{16509},
		Subnets: []string{
			"52.84.0.0/15", "54.230.0.0/16", "52.208.0.0/13",
		},
		Ports:   []string{"tcp:443", "tcp:5242", "tcp:4244", "udp:5243"},
		Enabled: true,
	},
	{
		ID:          "zoom",
		Name:        "Zoom",
		Group:       "messaging",
		Category:    "Video Conferencing",
		Description: "Zoom Video Meetings and Webinars Cloud",
		ASNs:        []int{39351},
		Subnets: []string{
			"170.114.0.0/16", "69.174.248.0/21", "69.174.252.0/22", "144.195.0.0/16",
			"3.7.35.0/25", "3.235.71.128/25",
		},
		Ports:   []string{"tcp:443", "tcp:8801-8802", "udp:3478-3479", "udp:8801-8810"},
		Enabled: true,
	},
	{
		ID:          "teams",
		Name:        "Microsoft Teams",
		Group:       "messaging",
		Category:    "Video Conferencing",
		Description: "Microsoft Teams, Skype for Business and Office365 Media",
		ASNs:        []int{8075},
		Subnets: []string{
			"52.112.0.0/14", "52.120.0.0/14", "13.107.64.0/18",
		},
		Ports:   []string{"tcp:443", "udp:3478-3481"},
		Enabled: true,
	},
	{
		ID:          "slack",
		Name:        "Slack",
		Group:       "messaging",
		Category:    "Messaging & Collaboration",
		Description: "Slack Team Communication, Huddles and File Transfer",
		ASNs:        []int{16509, 14618},
		Subnets: []string{
			"54.230.0.0/16", "52.84.0.0/15", "3.120.0.0/14",
		},
		Ports:   []string{"tcp:443", "udp:22466", "udp:50000-65535"},
		Enabled: true,
	},
	{
		ID:          "skype",
		Name:        "Skype",
		Group:       "messaging",
		Category:    "Messaging & VoIP",
		Description: "Microsoft Skype Video Calls and VoIP Relays",
		ASNs:        []int{8075},
		Subnets: []string{
			"13.107.64.0/18", "52.112.0.0/14",
		},
		Ports:   []string{"tcp:443", "udp:3478-3481"},
		Enabled: true,
	},
	{
		ID:          "google_meet",
		Name:        "Google Meet",
		Group:       "messaging",
		Category:    "Video Conferencing",
		Description: "Google Meet Enterprise Video Conferencing and WebRTC",
		ASNs:        []int{15169},
		Subnets: []string{
			"142.250.0.0/16", "172.217.0.0/16", "74.125.0.0/16",
		},
		Ports:   []string{"tcp:443", "udp:19302-19309"},
		Enabled: true,
	},
	{
		ID:          "webex",
		Name:        "Cisco Webex",
		Group:       "messaging",
		Category:    "Video Conferencing",
		Description: "Cisco Webex Meetings, Teams Collaboration and SIP Calling",
		ASNs:        []int{13445},
		Subnets: []string{
			"64.68.96.0/19", "66.114.160.0/20", "66.163.32.0/19", "173.243.0.0/20",
		},
		Ports:   []string{"tcp:443", "tcp:5004", "udp:9000", "udp:5004"},
		Enabled: true,
	},

	// ==================== Media Streaming ====================
	{
		ID:          "netflix",
		Name:        "Netflix",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Netflix Streaming Service & Open Connect Appliance CDN",
		ASNs:        []int{2906, 40027},
		Subnets: []string{
			"198.38.96.0/19", "198.45.48.0/20", "23.246.0.0/18", "45.57.0.0/17",
			"37.77.184.0/21", "64.120.128.0/17", "66.197.128.0/17", "185.2.220.0/22",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "youtube",
		Name:        "YouTube",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "YouTube and Google Video CDN Infrastructure",
		ASNs:        []int{15169},
		Subnets: []string{
			"172.217.0.0/16", "142.250.0.0/16", "216.58.192.0/19", "173.194.0.0/16",
			"74.125.0.0/16",
		},
		Ports:   []string{"tcp:80", "tcp:443", "udp:443"},
		Enabled: true,
	},
	{
		ID:          "spotify",
		Name:        "Spotify",
		Group:       "streaming",
		Category:    "Audio Streaming",
		Description: "Spotify Music Streaming and CDN Services",
		ASNs:        []int{8403},
		Subnets: []string{
			"35.186.224.0/19", "194.68.28.0/22", "193.182.8.0/21", "104.199.64.0/19",
		},
		Ports:   []string{"tcp:80", "tcp:443", "tcp:4070"},
		Enabled: true,
	},
	{
		ID:          "twitch",
		Name:        "Twitch",
		Group:       "streaming",
		Category:    "Live Streaming",
		Description: "Twitch Interactive Live Video Broadcasts and Chat",
		ASNs:        []int{46489, 16509},
		Subnets: []string{
			"199.9.248.0/21", "192.16.64.0/21", "185.42.204.0/22", "52.84.0.0/15",
		},
		Ports:   []string{"tcp:80", "tcp:443", "tcp:1935"},
		Enabled: true,
	},
	{
		ID:          "disneyplus",
		Name:        "Disney+",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Disney+ On-Demand Movie & Series Streaming",
		ASNs:        []int{16509},
		Subnets: []string{
			"13.224.0.0/14", "99.84.0.0/16", "108.156.0.0/14",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "prime_video",
		Name:        "Amazon Prime Video",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Amazon Prime Video & CloudFront Video Delivery",
		ASNs:        []int{16509},
		Subnets: []string{
			"52.84.0.0/15", "54.230.0.0/16", "13.224.0.0/14",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "apple_media",
		Name:        "Apple Music & TV+",
		Group:       "streaming",
		Category:    "Media Streaming",
		Description: "Apple Music, Apple TV+, Podcasts and iTunes Delivery",
		ASNs:        []int{714},
		Subnets: []string{
			"17.0.0.0/8", "17.248.128.0/17", "17.253.0.0/16",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "max",
		Name:        "HBO Max / Max",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Warner Bros. Discovery Max / HBO Max Video Streaming",
		ASNs:        []int{16509},
		Subnets: []string{
			"151.101.0.0/16", "13.224.0.0/14",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "hulu",
		Name:        "Hulu",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Hulu Subscription Video and Live TV Streaming",
		ASNs:        []int{23286},
		Subnets: []string{
			"208.91.156.0/22", "199.79.40.0/22",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "soundcloud",
		Name:        "SoundCloud",
		Group:       "streaming",
		Category:    "Audio Streaming",
		Description: "SoundCloud Audio Streaming and Music Distribution",
		ASNs:        []int{54113},
		Subnets: []string{
			"193.164.196.0/24", "151.101.0.0/16",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "deezer",
		Name:        "Deezer",
		Group:       "streaming",
		Category:    "Audio Streaming",
		Description: "Deezer Music Streaming and HiFi Audio CDN",
		ASNs:        []int{42861},
		Subnets: []string{
			"185.73.44.0/22",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "tidal",
		Name:        "TIDAL",
		Group:       "streaming",
		Category:    "Audio Streaming",
		Description: "TIDAL Hi-Res Lossless Audio Streaming",
		ASNs:        []int{16509},
		Subnets: []string{
			"54.230.0.0/16", "52.84.0.0/15",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "dailymotion",
		Name:        "Dailymotion",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Dailymotion Video Platform and Player CDN",
		ASNs:        []int{25547},
		Subnets: []string{
			"195.8.214.0/23", "195.8.212.0/24",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "vimeo",
		Name:        "Vimeo",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Vimeo High-Definition Video Hosting and CDN",
		ASNs:        []int{30141},
		Subnets: []string{
			"151.101.0.0/16", "199.232.0.0/16",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "kick",
		Name:        "Kick",
		Group:       "streaming",
		Category:    "Live Streaming",
		Description: "Kick Live Streaming Video and Creator Broadcasts",
		ASNs:        []int{13335},
		Subnets: []string{
			"104.18.0.0/16", "172.64.0.0/13",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},

	// ==================== Gaming & Game Launchers ====================
	{
		ID:          "steam",
		Name:        "Steam",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Valve Steam Store, Client, Community & Game Servers",
		ASNs:        []int{32590},
		Subnets: []string{
			"208.64.200.0/22", "208.78.164.0/22", "162.254.192.0/21", "155.133.224.0/19",
		},
		Ports:   []string{"tcp:27015-27030", "udp:27000-27100", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "epic_games",
		Name:        "Epic Games / Fortnite",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Epic Games Launcher, Unreal Engine & Fortnite Game Servers",
		ASNs:        []int{16509},
		Subnets: []string{
			"52.84.0.0/15", "54.230.0.0/16", "3.208.0.0/12",
		},
		Ports:   []string{"tcp:80", "tcp:443", "udp:7777-7780", "udp:9000-9999"},
		Enabled: true,
	},
	{
		ID:          "roblox",
		Name:        "Roblox",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Roblox Gaming Platform, Experiences and Game Servers",
		ASNs:        []int{22697},
		Subnets: []string{
			"128.116.0.0/17", "209.206.40.0/21",
		},
		Ports:   []string{"tcp:80", "tcp:443", "udp:49152-65535"},
		Enabled: true,
	},
	{
		ID:          "riot_games",
		Name:        "Riot Games (Valorant / LoL)",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "League of Legends, Valorant, Riot Client and Vanguard",
		ASNs:        []int{6507},
		Subnets: []string{
			"104.160.128.0/19", "162.249.72.0/21", "192.64.168.0/21",
		},
		Ports:   []string{"tcp:2099", "tcp:5223", "tcp:8088", "udp:5000-5500", "udp:8393-8400"},
		Enabled: true,
	},
	{
		ID:          "blizzard",
		Name:        "Blizzard / Battle.net",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Battle.net, World of Warcraft, Overwatch, Diablo, CoD",
		ASNs:        []int{57976},
		Subnets: []string{
			"137.221.64.0/19", "185.60.112.0/22", "24.105.0.0/18",
		},
		Ports:   []string{"tcp:1119", "tcp:3724", "tcp:6112-6114", "udp:1119", "udp:3724"},
		Enabled: true,
	},
	{
		ID:          "playstation",
		Name:        "PlayStation Network (PSN)",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Sony PlayStation Store, PS5/PS4 Online Gaming & PS Plus",
		ASNs:        []int{33353},
		Subnets: []string{
			"108.175.32.0/20", "198.107.128.0/18",
		},
		Ports:   []string{"tcp:80", "tcp:443", "tcp:3478-3480", "udp:3478-3479"},
		Enabled: true,
	},
	{
		ID:          "xbox",
		Name:        "Xbox Live",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Xbox Live Multiplayer, Game Pass and Xbox Cloud Gaming",
		ASNs:        []int{8075},
		Subnets: []string{
			"40.74.0.0/15", "52.160.0.0/11", "20.0.0.0/11",
		},
		Ports:   []string{"tcp:53", "tcp:80", "tcp:443", "tcp:3074", "udp:53", "udp:88", "udp:500", "udp:3074", "udp:3544", "udp:4500"},
		Enabled: true,
	},
	{
		ID:          "nintendo",
		Name:        "Nintendo Switch Online",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Nintendo eShop, Switch Online Multiplayer and Cloud Saves",
		ASNs:        []int{16509},
		Subnets: []string{
			"54.230.0.0/16", "52.84.0.0/15",
		},
		Ports:   []string{"tcp:80", "tcp:443", "udp:1-65535"},
		Enabled: true,
	},
	{
		ID:          "ea_origin",
		Name:        "Electronic Arts / EA App",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "EA Sports FC, Origin Client, Apex Legends and Battlefield",
		ASNs:        []int{2856, 16509},
		Subnets: []string{
			"159.153.0.0/16",
		},
		Ports:   []string{"tcp:80", "tcp:443", "tcp:9960-9969", "tcp:1024-1124", "udp:1024-1124"},
		Enabled: true,
	},
	{
		ID:          "ubisoft",
		Name:        "Ubisoft Connect",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Ubisoft Connect, Rainbow Six Siege, Assassin's Creed",
		ASNs:        []int{393798},
		Subnets: []string{
			"216.98.48.0/20",
		},
		Ports:   []string{"tcp:80", "tcp:443", "tcp:13000", "tcp:14000", "tcp:14008"},
		Enabled: true,
	},
	{
		ID:          "minecraft",
		Name:        "Minecraft",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Minecraft Java & Bedrock Multiplayer Servers and Realms",
		ASNs:        []int{16509, 8075},
		Subnets: []string{
			"52.84.0.0/15", "13.107.42.0/24",
		},
		Ports:   []string{"tcp:25565", "udp:25565", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "geforce_now",
		Name:        "NVIDIA GeForce NOW",
		Group:       "gaming",
		Category:    "Cloud Gaming",
		Description: "NVIDIA GeForce NOW Cloud Game Streaming Infrastructure",
		ASNs:        []int{30036},
		Subnets: []string{
			"216.228.112.0/20", "80.239.168.0/21",
		},
		Ports:   []string{"tcp:443", "udp:49003-49006", "udp:5000-5006"},
		Enabled: true,
	},

	// ==================== Remote Access & Desktop ====================
	{
		ID:          "anydesk",
		Name:        "AnyDesk",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "AnyDesk Remote Desktop Control and Relay Servers",
		ASNs:        []int{206499},
		Subnets: []string{
			"185.152.64.0/22",
		},
		Ports:   []string{"tcp:7070", "tcp:443", "tcp:80"},
		Enabled: true,
	},
	{
		ID:          "teamviewer",
		Name:        "TeamViewer",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "TeamViewer Remote Access and Coordination Routers",
		ASNs:        []int{41793},
		Subnets: []string{
			"185.188.32.0/22",
		},
		Ports:   []string{"tcp:5938", "tcp:443", "tcp:80"},
		Enabled: true,
	},
	{
		ID:          "rustdesk",
		Name:        "RustDesk",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "RustDesk Open Source Remote Desktop Software and Relays",
		ASNs:        []int{13335},
		Subnets: []string{
			"104.18.0.0/16", "172.64.0.0/13",
		},
		Ports:   []string{"tcp:21115-21119", "udp:21116"},
		Enabled: true,
	},
	{
		ID:          "rdp",
		Name:        "Remote Desktop (RDP)",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "Microsoft Remote Desktop Protocol (RDP)",
		Ports:       []string{"tcp:3389", "udp:3389"},
		Enabled:     true,
	},
	{
		ID:          "vnc",
		Name:        "VNC",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "Virtual Network Computing (VNC) Screen Sharing Protocol",
		Ports:       []string{"tcp:5900-5905"},
		Enabled:     true,
	},
	{
		ID:          "ssh",
		Name:        "SSH / SFTP",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "Secure Shell (SSH) and SFTP File Transfer",
		Ports:       []string{"tcp:22"},
		Enabled:     true,
	},
	{
		ID:          "telnet",
		Name:        "Telnet",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "Telnet Unencrypted Remote Terminal Protocol",
		Ports:       []string{"tcp:23"},
		Enabled:     true,
	},
	{
		ID:          "logmein",
		Name:        "LogMeIn / GoTo",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "LogMeIn, GoToMyPC and Rescue Remote Support",
		ASNs:        []int{14365},
		Subnets: []string{
			"216.52.233.0/24", "77.242.192.0/20", "64.94.18.0/24",
		},
		Ports:   []string{"tcp:443", "tcp:80", "tcp:8200"},
		Enabled: true,
	},
	{
		ID:          "chrome_remote_desktop",
		Name:        "Chrome Remote Desktop",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "Google Chrome Remote Desktop Access & WebRTC Relays",
		ASNs:        []int{15169},
		Subnets: []string{
			"142.250.0.0/16", "172.217.0.0/16",
		},
		Ports:   []string{"tcp:443", "udp:443", "udp:3478"},
		Enabled: true,
	},
	{
		ID:          "splashtop",
		Name:        "Splashtop",
		Group:       "remote_access",
		Category:    "Remote Access",
		Description: "Splashtop Remote Desktop and Business Access",
		ASNs:        []int{16509},
		Subnets: []string{
			"52.84.0.0/15", "54.230.0.0/16",
		},
		Ports:   []string{"tcp:443", "tcp:6783-6785"},
		Enabled: true,
	},

	// ==================== VPN & Anonymizers ====================
	{
		ID:          "tor",
		Name:        "Tor Network",
		Group:       "vpn_proxy",
		Category:    "Anonymizers & Proxies",
		Description: "Tor Anonymity Network Directory Authorities and Exit Relays",
		Subnets: []string{
			"86.59.21.38/32", "128.31.0.39/32", "131.188.40.189/32", "193.23.244.244/32",
			"194.109.206.212/32", "204.13.164.118/32", "199.58.81.140/32",
		},
		Ports:   []string{"tcp:9001", "tcp:9030", "tcp:9050", "tcp:9051"},
		Enabled: true,
	},
	{
		ID:          "wireguard",
		Name:        "WireGuard VPN",
		Group:       "vpn_proxy",
		Category:    "VPN Protocols",
		Description: "WireGuard Fast & Modern UDP VPN Protocol",
		Ports:       []string{"udp:51820"},
		Enabled:     true,
	},
	{
		ID:          "openvpn",
		Name:        "OpenVPN",
		Group:       "vpn_proxy",
		Category:    "VPN Protocols",
		Description: "OpenVPN SSL/TLS Virtual Private Network Protocol",
		Ports:       []string{"udp:1194", "tcp:1194", "tcp:443", "udp:443"},
		Enabled:     true,
	},
	{
		ID:          "ipsec",
		Name:        "IPsec / IKEv2",
		Group:       "vpn_proxy",
		Category:    "VPN Protocols",
		Description: "IPsec, IKEv2 and NAT-Traversal VPN Protocols",
		Ports:       []string{"udp:500", "udp:4500"},
		Enabled:     true,
	},
	{
		ID:          "cloudflare_warp",
		Name:        "Cloudflare WARP",
		Group:       "vpn_proxy",
		Category:    "VPN & Proxies",
		Description: "Cloudflare WARP VPN, Zero Trust and 1.1.1.1 Gateway",
		ASNs:        []int{13335},
		Subnets: []string{
			"162.158.0.0/15", "172.64.0.0/13", "104.16.0.0/12",
		},
		Ports:   []string{"udp:2408", "udp:500", "udp:4500"},
		Enabled: true,
	},
	{
		ID:          "nordvpn",
		Name:        "NordVPN",
		Group:       "vpn_proxy",
		Category:    "Commercial VPNs",
		Description: "NordVPN Servers, NordLynx and Meshnet Relays",
		ASNs:        []int{212238},
		Subnets: []string{
			"185.228.168.0/22", "194.35.232.0/22", "194.35.233.0/24",
		},
		Ports:   []string{"udp:1194", "tcp:443", "udp:51820"},
		Enabled: true,
	},
	{
		ID:          "expressvpn",
		Name:        "ExpressVPN",
		Group:       "vpn_proxy",
		Category:    "Commercial VPNs",
		Description: "ExpressVPN Lightway and OpenVPN Commercial Relays",
		ASNs:        []int{16509},
		Subnets: []string{
			"52.84.0.0/15", "13.224.0.0/14",
		},
		Ports:   []string{"udp:1194", "tcp:443", "udp:443"},
		Enabled: true,
	},
	{
		ID:          "protonvpn",
		Name:        "ProtonVPN",
		Group:       "vpn_proxy",
		Category:    "Commercial VPNs",
		Description: "ProtonVPN Secure Core and Privacy VPN Infrastructure",
		ASNs:        []int{200593},
		Subnets: []string{
			"185.159.157.0/24", "185.159.158.0/24", "185.70.40.0/22",
		},
		Ports:   []string{"udp:1194", "tcp:443", "udp:51820"},
		Enabled: true,
	},
	{
		ID:          "surfshark",
		Name:        "Surfshark",
		Group:       "vpn_proxy",
		Category:    "Commercial VPNs",
		Description: "Surfshark CleanWeb and MultiHop VPN Servers",
		ASNs:        []int{13335},
		Subnets: []string{
			"104.18.0.0/16", "172.64.0.0/13",
		},
		Ports:   []string{"udp:1194", "tcp:443", "udp:51820"},
		Enabled: true,
	},
	{
		ID:          "shadowsocks",
		Name:        "Shadowsocks / V2Ray",
		Group:       "vpn_proxy",
		Category:    "Anonymizers & Proxies",
		Description: "Shadowsocks, VMess, VLESS and SOCKS5 Obfuscated Proxies",
		Ports:       []string{"tcp:8388", "udp:8388", "tcp:1080"},
		Enabled:     true,
	},
	{
		ID:          "i2p",
		Name:        "I2P Network",
		Group:       "vpn_proxy",
		Category:    "Anonymizers & Proxies",
		Description: "Invisible Internet Project (I2P) Anonymous P2P Layer",
		Ports:       []string{"tcp:7654", "tcp:7656", "tcp:7657", "udp:7655"},
		Enabled:     true,
	},

	// ==================== Cloud Infrastructure & Storage ====================
	{
		ID:          "google_drive",
		Name:        "Google Drive & Docs",
		Group:       "cloud_storage",
		Category:    "Cloud Storage & SaaS",
		Description: "Google Drive, Docs, Sheets, Slides and Cloud Storage",
		ASNs:        []int{15169},
		Subnets: []string{
			"142.250.0.0/16", "172.217.0.0/16", "216.58.192.0/19",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "onedrive",
		Name:        "OneDrive & SharePoint",
		Group:       "cloud_storage",
		Category:    "Cloud Storage & SaaS",
		Description: "Microsoft OneDrive Personal & Business, SharePoint Online",
		ASNs:        []int{8075},
		Subnets: []string{
			"13.107.136.0/22", "13.107.6.0/23", "52.108.0.0/14", "20.0.0.0/11",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "dropbox",
		Name:        "Dropbox",
		Group:       "cloud_storage",
		Category:    "Cloud Storage & SaaS",
		Description: "Dropbox Cloud Storage, Paper and LAN Sync",
		ASNs:        []int{19679},
		Subnets: []string{
			"162.125.0.0/16", "108.160.160.0/20", "199.47.216.0/22",
		},
		Ports:   []string{"tcp:80", "tcp:443", "tcp:17500", "udp:17500"},
		Enabled: true,
	},
	{
		ID:          "box",
		Name:        "Box",
		Group:       "cloud_storage",
		Category:    "Cloud Storage & SaaS",
		Description: "Box Enterprise Cloud Content Management",
		ASNs:        []int{22207},
		Subnets: []string{
			"74.112.184.0/21", "107.152.24.0/21",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "mega",
		Name:        "MEGA.nz",
		Group:       "cloud_storage",
		Category:    "Cloud Storage & SaaS",
		Description: "MEGA Encrypted Cloud Storage and File Transfers",
		ASNs:        []int{205809},
		Subnets: []string{
			"31.216.144.0/21",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "icloud",
		Name:        "Apple iCloud",
		Group:       "cloud_storage",
		Category:    "Cloud Storage & SaaS",
		Description: "Apple iCloud Backup, Drive, Photos and Private Relay",
		ASNs:        []int{714},
		Subnets: []string{
			"17.0.0.0/8",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "aws",
		Name:        "Amazon AWS",
		Group:       "cloud_storage",
		Category:    "Cloud Infrastructure",
		Description: "Amazon Web Services (AWS) EC2, S3, CloudFront and APIs",
		ASNs:        []int{16509},
		Subnets: []string{
			"3.0.0.0/9", "52.0.0.0/11", "54.0.0.0/11",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "azure",
		Name:        "Microsoft Azure",
		Group:       "cloud_storage",
		Category:    "Cloud Infrastructure",
		Description: "Microsoft Azure Cloud Services, VMs, Blobs and CDN",
		ASNs:        []int{8075},
		Subnets: []string{
			"20.0.0.0/11", "40.74.0.0/15", "52.160.0.0/11",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "gcp",
		Name:        "Google Cloud Platform (GCP)",
		Group:       "cloud_storage",
		Category:    "Cloud Infrastructure",
		Description: "Google Cloud Platform Compute, Storage and Global VPC",
		ASNs:        []int{15169},
		Subnets: []string{
			"34.64.0.0/10", "35.184.0.0/13",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "cloudflare",
		Name:        "Cloudflare CDN",
		Group:       "cloud_storage",
		Category:    "Cloud Infrastructure",
		Description: "Cloudflare Global Anycast Edge CDN and DDoS Protection",
		ASNs:        []int{13335},
		Subnets: []string{
			"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
			"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
			"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
			"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		},
		Ports:   []string{"tcp:80", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "github",
		Name:        "GitHub",
		Group:       "cloud_storage",
		Category:    "Developer Platforms",
		Description: "GitHub Git Repositories, Actions, Releases and Copilot",
		ASNs:        []int{36459},
		Subnets: []string{
			"140.82.112.0/20", "192.30.252.0/22", "185.199.108.0/22", "20.201.28.151/32",
		},
		Ports:   []string{"tcp:80", "tcp:443", "tcp:22"},
		Enabled: true,
	},
	{
		ID:          "gitlab",
		Name:        "GitLab",
		Group:       "cloud_storage",
		Category:    "Developer Platforms",
		Description: "GitLab Cloud Repositories, CI/CD Runners and Registry",
		ASNs:        []int{13335, 16509},
		Subnets: []string{
			"172.65.251.0/24", "34.74.90.0/24",
		},
		Ports:   []string{"tcp:80", "tcp:443", "tcp:22"},
		Enabled: true,
	},

	// ==================== P2P & File Sharing ====================
	{
		ID:          "bittorrent",
		Name:        "BitTorrent / P2P",
		Group:       "p2p",
		Category:    "File Sharing & P2P",
		Description: "BitTorrent Peer-to-Peer Protocol & Public DHT Networks",
		Subnets: []string{
			"67.215.224.0/19", "176.103.48.0/20", "185.125.190.0/24",
		},
		Ports:   []string{"tcp:6881-6889", "udp:6881-6889", "tcp:1337"},
		Enabled: true,
	},
	{
		ID:          "emule",
		Name:        "eMule / eDonkey",
		Group:       "p2p",
		Category:    "File Sharing & P2P",
		Description: "eMule, eDonkey2000 and Kad P2P File Sharing Network",
		Ports:       []string{"tcp:4662", "udp:4672"},
		Enabled:     true,
	},
	{
		ID:          "soulseek",
		Name:        "Soulseek",
		Group:       "p2p",
		Category:    "File Sharing & P2P",
		Description: "Soulseek P2P Music File Sharing Protocol",
		Ports:       []string{"tcp:2242", "tcp:2240"},
		Enabled:     true,
	},
	{
		ID:          "ipfs",
		Name:        "IPFS",
		Group:       "p2p",
		Category:    "File Sharing & P2P",
		Description: "InterPlanetary File System Distributed Web Protocol",
		Ports:       []string{"tcp:4001", "udp:4001", "tcp:5001", "tcp:8080"},
		Enabled:     true,
	},

	// ==================== Crypto & Blockchain ====================
	{
		ID:          "bitcoin",
		Name:        "Bitcoin Network",
		Group:       "crypto",
		Category:    "Crypto & Blockchain",
		Description: "Bitcoin Core P2P Node Gossip and Block Propagation",
		Ports:       []string{"tcp:8333", "tcp:18333"},
		Enabled:     true,
	},
	{
		ID:          "ethereum",
		Name:        "Ethereum Network",
		Group:       "crypto",
		Category:    "Crypto & Blockchain",
		Description: "Ethereum Execution and Consensus P2P Node Protocols",
		Ports:       []string{"tcp:30303", "udp:30303"},
		Enabled:     true,
	},
	{
		ID:          "monero",
		Name:        "Monero",
		Group:       "crypto",
		Category:    "Crypto & Blockchain",
		Description: "Monero Privacy Cryptocurrency P2P Nodes and Relays",
		Ports:       []string{"tcp:18080", "tcp:18081", "tcp:3333"},
		Enabled:     true,
	},
	{
		ID:          "stratum_mining",
		Name:        "Stratum Mining Protocol",
		Group:       "crypto",
		Category:    "Crypto & Blockchain",
		Description: "Stratum Protocol for ASIC and GPU Cryptocurrency Mining Pools",
		Ports:       []string{"tcp:3333", "tcp:4444", "tcp:5555", "tcp:7777", "tcp:8888", "tcp:9999"},
		Enabled:     true,
	},
	{
		ID:          "binance",
		Name:        "Binance",
		Group:       "crypto",
		Category:    "Crypto Exchanges",
		Description: "Binance Cryptocurrency Exchange Platform and Trading WebSockets",
		ASNs:        []int{13335},
		Subnets: []string{
			"104.18.0.0/16", "172.64.0.0/13",
		},
		Ports:   []string{"tcp:443"},
		Enabled: true,
	},
	{
		ID:          "coinbase",
		Name:        "Coinbase",
		Group:       "crypto",
		Category:    "Crypto Exchanges",
		Description: "Coinbase Exchange and Advanced Trade Trading APIs",
		ASNs:        []int{16509},
		Subnets: []string{
			"52.84.0.0/15", "54.230.0.0/16",
		},
		Ports:   []string{"tcp:443"},
		Enabled: true,
	},

	// ==================== Network Services & Protocols ====================
	{
		ID:          "doh_dot",
		Name:        "DoH / DoT Encrypted DNS",
		Group:       "network_services",
		Category:    "Network Infrastructure",
		Description: "DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) Encrypted Resolvers",
		ASNs:        []int{13335, 15169},
		Subnets: []string{
			"1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32",
			"149.112.112.112/32", "94.140.14.14/32", "94.140.15.15/32",
		},
		Ports:   []string{"tcp:853", "udp:853", "tcp:443"},
		Enabled: true,
	},
	{
		ID:          "ntp",
		Name:        "Network Time Protocol (NTP)",
		Group:       "network_services",
		Category:    "Network Infrastructure",
		Description: "NTP Time Synchronization Protocol",
		Ports:       []string{"udp:123"},
		Enabled:     true,
	},
	{
		ID:          "speedtest",
		Name:        "Ookla Speedtest",
		Group:       "network_services",
		Category:    "Diagnostics & Testing",
		Description: "Ookla Speedtest Servers and Bandwidth Benchmarks",
		ASNs:        []int{16509},
		Subnets: []string{
			"151.101.0.0/16",
		},
		Ports:   []string{"tcp:8080", "tcp:5060", "udp:8080"},
		Enabled: true,
	},
	{
		ID:          "quic_http3",
		Name:        "QUIC / HTTP3",
		Group:       "network_services",
		Category:    "Web Protocols",
		Description: "QUIC UDP Transport Protocol and HTTP/3 Web Traffic",
		Ports:       []string{"udp:443"},
		Enabled:     true,
	},

	// ==================== More Video & Media Streaming ====================
	{
		ID:          "crunchyroll",
		Name:        "Crunchyroll",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Crunchyroll Anime Streaming Platform and Media CDN",
		ASNs:        []int{16509},
		Subnets:     []string{"13.224.0.0/14", "99.84.0.0/16", "52.84.0.0/15"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "plutotv",
		Name:        "Pluto TV",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Pluto TV Free Live Streaming Television and Movies",
		ASNs:        []int{16509},
		Subnets:     []string{"54.230.0.0/16", "52.84.0.0/15"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "tubi",
		Name:        "Tubi TV",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Tubi Free Movies & TV Streaming (Fox Corporation)",
		ASNs:        []int{16509},
		Subnets:     []string{"13.224.0.0/14", "52.84.0.0/15"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "plex",
		Name:        "Plex",
		Group:       "streaming",
		Category:    "Media Streaming",
		Description: "Plex Media Server, Live TV, Remote Access and Relays",
		Ports:       []string{"tcp:32400", "tcp:80", "tcp:443", "udp:32410-32414"},
		Enabled:     true,
	},
	{
		ID:          "peacock",
		Name:        "Peacock TV",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Peacock Streaming Service (NBCUniversal / Comcast)",
		ASNs:        []int{16509},
		Subnets:     []string{"13.224.0.0/14", "99.84.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "paramountplus",
		Name:        "Paramount+",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Paramount+ On-Demand Movies, Series and Live CBS Sports",
		ASNs:        []int{16509},
		Subnets:     []string{"151.101.0.0/16", "13.224.0.0/14"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "dazn",
		Name:        "DAZN",
		Group:       "streaming",
		Category:    "Sports Streaming",
		Description: "DAZN Live and On-Demand Sports Streaming Platform",
		ASNs:        []int{16509},
		Subnets:     []string{"52.84.0.0/15", "54.230.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "f1tv",
		Name:        "F1 TV",
		Group:       "streaming",
		Category:    "Sports Streaming",
		Description: "Formula 1 TV Live Races, Onboards and Telemetry",
		ASNs:        []int{16509},
		Subnets:     []string{"13.224.0.0/14", "52.84.0.0/15"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "ertflix",
		Name:        "ERTflix",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "ERTflix Greek National Television On-Demand & Live TV",
		ASNs:        []int{3329},
		Subnets:     []string{"195.167.96.0/19", "62.217.128.0/18"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "cosmotetv",
		Name:        "COSMOTE TV",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "COSMOTE TV OTT Greek Streaming & Sports Platform",
		ASNs:        []int{6799},
		Subnets:     []string{"212.205.0.0/16", "195.167.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "novago",
		Name:        "Nova GO / EON",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "Nova EON TV Streaming Platform and Sports",
		ASNs:        []int{5408},
		Subnets:     []string{"62.38.0.0/16", "213.16.128.0/17"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "ant1plus",
		Name:        "ANT1+",
		Group:       "streaming",
		Category:    "Video Streaming",
		Description: "ANT1+ Greek Entertainment & Sports Streaming Platform",
		ASNs:        []int{16509},
		Subnets:     []string{"13.224.0.0/14", "52.84.0.0/15"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},

	// ==================== More Social & Dating ====================
	{
		ID:          "tinder",
		Name:        "Tinder",
		Group:       "social_media",
		Category:    "Social & Dating",
		Description: "Tinder Dating Platform and Media CDN",
		ASNs:        []int{16509},
		Subnets:     []string{"52.84.0.0/15", "54.230.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "badoo",
		Name:        "Badoo",
		Group:       "social_media",
		Category:    "Social & Dating",
		Description: "Badoo Social Dating Network",
		ASNs:        []int{43849},
		Subnets:     []string{"195.12.160.0/19", "185.120.48.0/22"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "bumble",
		Name:        "Bumble",
		Group:       "social_media",
		Category:    "Social & Dating",
		Description: "Bumble Dating, BFF and Bizz Social Platform",
		ASNs:        []int{16509},
		Subnets:     []string{"54.230.0.0/16", "52.84.0.0/15"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "bereal",
		Name:        "BeReal",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "BeReal Spontaneous Photo Sharing Social Network",
		ASNs:        []int{16509},
		Subnets:     []string{"13.224.0.0/14", "99.84.0.0/16"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "clubhouse",
		Name:        "Clubhouse",
		Group:       "social_media",
		Category:    "Social Audio",
		Description: "Clubhouse Drop-In Social Voice Audio App",
		ASNs:        []int{16509},
		Subnets:     []string{"54.230.0.0/16", "52.84.0.0/15"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "rumble",
		Name:        "Rumble",
		Group:       "social_media",
		Category:    "Video Platform",
		Description: "Rumble Video Sharing Platform and Live Streaming",
		ASNs:        []int{396986},
		Subnets:     []string{"204.145.64.0/19", "143.204.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "truth_social",
		Name:        "Truth Social",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "Truth Social Media Platform and Feeds",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "line",
		Name:        "LINE",
		Group:       "social_media",
		Category:    "Messaging & Social",
		Description: "LINE Instant Messaging, Voice/Video and Social Timeline",
		ASNs:        []int{23576},
		Subnets:     []string{"147.92.128.0/17", "203.104.128.0/18"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "kakaotalk",
		Name:        "KakaoTalk",
		Group:       "social_media",
		Category:    "Messaging & Social",
		Description: "KakaoTalk Messenger and South Korea Social Platform",
		ASNs:        []int{9953},
		Subnets:     []string{"110.76.140.0/22", "211.231.96.0/20"},
		Ports:       []string{"tcp:80", "tcp:443", "tcp:5222"},
		Enabled:     true,
	},
	{
		ID:          "weibo",
		Name:        "Sina Weibo",
		Group:       "social_media",
		Category:    "Social Media",
		Description: "Sina Weibo Chinese Microblogging and Media Platform",
		ASNs:        []int{45142},
		Subnets:     []string{"114.134.80.0/20", "123.125.104.0/21"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},

	// ==================== More Messaging & Collaboration ====================
	{
		ID:          "mattermost",
		Name:        "Mattermost",
		Group:       "messaging",
		Category:    "Team Collaboration",
		Description: "Mattermost Secure Team Messaging and DevOps Collaboration",
		Ports:       []string{"tcp:8065", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "rocketchat",
		Name:        "Rocket.Chat",
		Group:       "messaging",
		Category:    "Team Collaboration",
		Description: "Rocket.Chat Open Source Communications Hub",
		Ports:       []string{"tcp:3000", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "matrix",
		Name:        "Matrix / Element",
		Group:       "messaging",
		Category:    "Decentralized Chat",
		Description: "Matrix.org Decentralized Protocol and Element Messenger",
		Ports:       []string{"tcp:8448", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "jitsi",
		Name:        "Jitsi Meet",
		Group:       "messaging",
		Category:    "Video Conferencing",
		Description: "Jitsi Meet Open Source WebRTC Encrypted Video Conferencing",
		Ports:       []string{"tcp:443", "udp:10000"},
		Enabled:     true,
	},
	{
		ID:          "teamspeak",
		Name:        "TeamSpeak",
		Group:       "messaging",
		Category:    "Voice Chat",
		Description: "TeamSpeak 3 Low-Latency VoIP Gaming Servers",
		Ports:       []string{"udp:9987", "tcp:10011", "tcp:30033"},
		Enabled:     true,
	},
	{
		ID:          "mumble",
		Name:        "Mumble",
		Group:       "messaging",
		Category:    "Voice Chat",
		Description: "Mumble Open Source Low-Latency Encrypted Voice Chat",
		Ports:       []string{"tcp:64738", "udp:64738"},
		Enabled:     true,
	},

	// ==================== More Gaming & Launchers ====================
	{
		ID:          "gog_galaxy",
		Name:        "GOG Galaxy",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "CD Projekt GOG.com DRM-Free Game Client & Store",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "itchio",
		Name:        "Itch.io",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Itch.io Indie Game Marketplace and Client",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "supercell",
		Name:        "Supercell Games",
		Group:       "gaming",
		Category:    "Mobile Gaming",
		Description: "Brawl Stars, Clash of Clans, Clash Royale, Hay Day",
		ASNs:        []int{16509},
		Subnets:     []string{"52.84.0.0/15", "54.230.0.0/16"},
		Ports:       []string{"tcp:9339", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "genshin_impact",
		Name:        "Genshin Impact / HoYoverse",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Genshin Impact, Honkai: Star Rail, Zenless Zone Zero (Cognosphere)",
		ASNs:        []int{16509},
		Subnets:     []string{"54.230.0.0/16", "52.84.0.0/15", "13.224.0.0/14"},
		Ports:       []string{"tcp:80", "tcp:443", "udp:22101-22102"},
		Enabled:     true,
	},
	{
		ID:          "pubg",
		Name:        "PUBG: BATTLEGROUNDS",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "PUBG Krafton Multiplayer Game Servers",
		ASNs:        []int{16509},
		Subnets:     []string{"52.84.0.0/15", "3.208.0.0/12"},
		Ports:       []string{"tcp:80", "tcp:443", "udp:7000-7999"},
		Enabled:     true,
	},
	{
		ID:          "warframe",
		Name:        "Warframe",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Warframe Digital Extremes Multiplayer Cooperative Servers",
		Ports:       []string{"tcp:6695-6699", "udp:4950", "udp:4955"},
		Enabled:     true,
	},
	{
		ID:          "wargaming",
		Name:        "World of Tanks / Wargaming",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "World of Tanks, World of Warships, Wargaming.net Game Servers",
		ASNs:        []int{48876},
		Subnets:     []string{"92.223.0.0/16", "185.12.240.0/22"},
		Ports:       []string{"tcp:20014", "tcp:20018", "udp:32800-32880"},
		Enabled:     true,
	},
	{
		ID:          "war_thunder",
		Name:        "War Thunder",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "War Thunder Gaijin Entertainment Military MMO Combat Servers",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443", "udp:20010-20020"},
		Enabled:     true,
	},
	{
		ID:          "tarkov",
		Name:        "Escape from Tarkov",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Battlestate Games Escape from Tarkov Raid Servers",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443", "udp:17000-17100"},
		Enabled:     true,
	},
	{
		ID:          "destiny",
		Name:        "Destiny 2",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Bungie Destiny 2 Online Multiplayer Game Servers",
		Ports:       []string{"tcp:443", "udp:3074", "udp:3097"},
		Enabled:     true,
	},
	{
		ID:          "square_enix",
		Name:        "Square Enix / FFXIV",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Square Enix & Final Fantasy XIV Online World Servers",
		ASNs:        []int{11425},
		Subnets:     []string{"124.150.152.0/22", "202.67.48.0/20"},
		Ports:       []string{"tcp:54992-55027"},
		Enabled:     true,
	},
	{
		ID:          "rockstar",
		Name:        "Rockstar Games / GTA Online",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "Rockstar Games Launcher, GTA Online, Red Dead Online",
		ASNs:        []int{16509},
		Subnets:     []string{"52.84.0.0/15", "54.230.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443", "udp:6672", "udp:61455-61458"},
		Enabled:     true,
	},
	{
		ID:          "bethesda",
		Name:        "Bethesda / ZeniMax",
		Group:       "gaming",
		Category:    "Gaming",
		Description: "The Elder Scrolls Online, Fallout 76, Bethesda.net",
		ASNs:        []int{16509},
		Subnets:     []string{"52.84.0.0/15", "54.230.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},

	// ==================== More Cloud, Dev & Storage ====================
	{
		ID:          "digitalocean",
		Name:        "DigitalOcean",
		Group:       "cloud_storage",
		Category:    "Cloud Infrastructure",
		Description: "DigitalOcean Droplets, Spaces, Managed Databases & CDN",
		ASNs:        []int{14061},
		Subnets:     []string{"138.68.0.0/16", "159.203.0.0/16", "167.99.0.0/16", "134.209.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443", "tcp:22"},
		Enabled:     true,
	},
	{
		ID:          "hetzner",
		Name:        "Hetzner Cloud",
		Group:       "cloud_storage",
		Category:    "Cloud Infrastructure",
		Description: "Hetzner Online Dedicated Servers, Cloud VMs and Storage Boxes",
		ASNs:        []int{24940},
		Subnets:     []string{"78.46.0.0/15", "88.198.0.0/16", "136.243.0.0/16", "168.119.0.0/16", "159.69.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443", "tcp:22"},
		Enabled:     true,
	},
	{
		ID:          "ovhcloud",
		Name:        "OVHcloud",
		Group:       "cloud_storage",
		Category:    "Cloud Infrastructure",
		Description: "OVH Dedicated Servers, Public Cloud and Anti-DDoS Backbone",
		ASNs:        []int{16276},
		Subnets:     []string{"51.68.0.0/14", "146.59.0.0/16", "178.32.0.0/15", "188.165.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443", "tcp:22"},
		Enabled:     true,
	},
	{
		ID:          "oracle_cloud",
		Name:        "Oracle Cloud (OCI)",
		Group:       "cloud_storage",
		Category:    "Cloud Infrastructure",
		Description: "Oracle Cloud Infrastructure (OCI) Compute, VCN and Autonomous DB",
		ASNs:        []int{31898},
		Subnets:     []string{"129.213.0.0/16", "130.61.0.0/16", "134.70.0.0/16", "140.238.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443", "tcp:22"},
		Enabled:     true,
	},
	{
		ID:          "docker_hub",
		Name:        "Docker Hub",
		Group:       "cloud_storage",
		Category:    "Developer Platforms",
		Description: "Docker Hub Container Image Registry and Docker Daemon Pulls",
		ASNs:        []int{16509},
		Subnets:     []string{"54.230.0.0/16", "52.84.0.0/15", "13.224.0.0/14"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "npmjs",
		Name:        "npm Registry",
		Group:       "cloud_storage",
		Category:    "Developer Platforms",
		Description: "Node.js npm Package Registry and CLI Package Installs",
		ASNs:        []int{13335},
		Subnets:     []string{"104.16.0.0/13", "104.24.0.0/14"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "pypi",
		Name:        "PyPI",
		Group:       "cloud_storage",
		Category:    "Developer Platforms",
		Description: "Python Package Index (pip) Repository and Distribution",
		ASNs:        []int{6461},
		Subnets:     []string{"151.101.0.0/16", "199.232.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "bitbucket",
		Name:        "Bitbucket",
		Group:       "cloud_storage",
		Category:    "Developer Platforms",
		Description: "Atlassian Bitbucket Cloud Git Repositories and Pipelines",
		ASNs:        []int{16509},
		Subnets:     []string{"104.192.141.0/24", "18.205.93.0/25"},
		Ports:       []string{"tcp:80", "tcp:443", "tcp:22"},
		Enabled:     true,
	},
	{
		ID:          "jira_confluence",
		Name:        "Atlassian Jira & Confluence",
		Group:       "cloud_storage",
		Category:    "Work Management",
		Description: "Atlassian Cloud Jira Issue Tracker and Confluence Team Wiki",
		ASNs:        []int{16509},
		Subnets:     []string{"13.224.0.0/14", "52.84.0.0/15"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "notion",
		Name:        "Notion",
		Group:       "cloud_storage",
		Category:    "Productivity & Notes",
		Description: "Notion Connected Workspace, Docs, Wikis and Projects",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "asana",
		Name:        "Asana",
		Group:       "cloud_storage",
		Category:    "Work Management",
		Description: "Asana Enterprise Work Management and Team Projects",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "trello",
		Name:        "Trello",
		Group:       "cloud_storage",
		Category:    "Productivity",
		Description: "Trello Kanban Boards, Lists and Team Cards",
		ASNs:        []int{16509},
		Subnets:     []string{"54.230.0.0/16", "52.84.0.0/15"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "figma",
		Name:        "Figma",
		Group:       "cloud_storage",
		Category:    "Design & Collaboration",
		Description: "Figma Collaborative Interface Design and Prototyping Tool",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "canva",
		Name:        "Canva",
		Group:       "cloud_storage",
		Category:    "Design & Visuals",
		Description: "Canva Online Graphic Design and Visual Communication Platform",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "adobe_creative_cloud",
		Name:        "Adobe Creative Cloud",
		Group:       "cloud_storage",
		Category:    "Design & Media",
		Description: "Photoshop, Illustrator, Premiere Pro, Creative Cloud Sync and Fonts",
		ASNs:        []int{16509},
		Subnets:     []string{"52.84.0.0/15", "54.230.0.0/16", "13.224.0.0/14"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},

	// ==================== More Audio & Music ====================
	{
		ID:          "bandcamp",
		Name:        "Bandcamp",
		Group:       "streaming",
		Category:    "Music Platform",
		Description: "Bandcamp Independent Music Platform and Direct Artist Streaming",
		ASNs:        []int{15169},
		Subnets:     []string{"142.250.0.0/16", "172.217.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "mixcloud",
		Name:        "Mixcloud",
		Group:       "streaming",
		Category:    "Music Streaming",
		Description: "Mixcloud DJ Mixes, Radio Shows and Podcasts",
		ASNs:        []int{16509},
		Subnets:     []string{"54.230.0.0/16", "52.84.0.0/15"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "pandora",
		Name:        "Pandora",
		Group:       "streaming",
		Category:    "Audio Streaming",
		Description: "Pandora Personalized Radio and Music Streams",
		ASNs:        []int{22624},
		Subnets:     []string{"208.85.40.0/21", "64.12.168.0/22"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "tunein",
		Name:        "TuneIn",
		Group:       "streaming",
		Category:    "Live Radio",
		Description: "TuneIn Live Sports, Music, News and Podcasts Online Radio",
		ASNs:        []int{16509},
		Subnets:     []string{"52.84.0.0/15", "54.230.0.0/16"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "audiomack",
		Name:        "Audiomack",
		Group:       "streaming",
		Category:    "Audio Streaming",
		Description: "Audiomack Free Music Sharing and Mixtape Streaming",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:80", "tcp:443"},
		Enabled:     true,
	},

	// ==================== More AI & LLMs ====================
	{
		ID:          "mistral_ai",
		Name:        "Mistral AI / Le Chat",
		Group:       "ai",
		Category:    "AI & Productivity",
		Description: "Mistral AI Foundation Models, Le Chat and La Plateforme API",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "cohere",
		Name:        "Cohere",
		Group:       "ai",
		Category:    "AI & Productivity",
		Description: "Cohere Enterprise LLMs, Command R+ and Embeddings API",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "runway",
		Name:        "Runway",
		Group:       "ai",
		Category:    "AI Video Creation",
		Description: "Runway Gen-2 & Gen-3 Generative Video Creation Tools",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "elevenlabs",
		Name:        "ElevenLabs",
		Group:       "ai",
		Category:    "AI Audio & Speech",
		Description: "ElevenLabs Realistic AI Voice Generator and Text to Speech API",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "suno",
		Name:        "Suno AI",
		Group:       "ai",
		Category:    "AI Music",
		Description: "Suno AI Text-to-Music Song Generation Studio",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "poe",
		Name:        "Poe (Quora)",
		Group:       "ai",
		Category:    "AI Aggregator",
		Description: "Poe by Quora Fast, Multi-Bot AI Chatbot Platform",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},

	// ==================== More Crypto & Exchanges ====================
	{
		ID:          "kraken",
		Name:        "Kraken",
		Group:       "crypto",
		Category:    "Crypto Exchanges",
		Description: "Kraken Digital Asset Exchange Platform and Futures Trading",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "kucoin",
		Name:        "KuCoin",
		Group:       "crypto",
		Category:    "Crypto Exchanges",
		Description: "KuCoin Cryptocurrency Exchange and Spot/Futures API",
		ASNs:        []int{16509},
		Subnets:     []string{"54.230.0.0/16", "52.84.0.0/15"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "bybit",
		Name:        "Bybit",
		Group:       "crypto",
		Category:    "Crypto Exchanges",
		Description: "Bybit Cryptocurrency Derivatives & Spot Trading Platform",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "okx",
		Name:        "OKX",
		Group:       "crypto",
		Category:    "Crypto Exchanges",
		Description: "OKX Crypto Exchange, Web3 Wallet and DeFi Platform",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "opensea",
		Name:        "OpenSea",
		Group:       "crypto",
		Category:    "NFT & Web3",
		Description: "OpenSea Web3 NFT Marketplace and Digital Collectibles",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "metamask_rpc",
		Name:        "MetaMask / Web3 RPCs",
		Group:       "crypto",
		Category:    "Web3 Infrastructure",
		Description: "ConsenSys Infura, Alchemy and Public Blockchain RPC Relays",
		ASNs:        []int{13335, 16509},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13", "52.84.0.0/15"},
		Ports:       []string{"tcp:443"},
		Enabled:     true,
	},

	// ==================== More VPNs & Privacy ====================
	{
		ID:          "mullvad",
		Name:        "Mullvad VPN",
		Group:       "vpn_proxy",
		Category:    "Privacy VPNs",
		Description: "Mullvad No-Log Privacy VPN Relays and WireGuard Servers",
		ASNs:        []int{39351},
		Subnets:     []string{"193.138.218.0/24", "185.213.154.0/24"},
		Ports:       []string{"udp:51820", "udp:1194", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "windscribe",
		Name:        "Windscribe VPN",
		Group:       "vpn_proxy",
		Category:    "Privacy VPNs",
		Description: "Windscribe VPN and ROBERT Ad-Blocking Privacy Network",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"udp:51820", "udp:1194", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "pia_vpn",
		Name:        "Private Internet Access",
		Group:       "vpn_proxy",
		Category:    "Privacy VPNs",
		Description: "Private Internet Access (PIA) NextGen VPN Servers",
		ASNs:        []int{13335},
		Subnets:     []string{"104.18.0.0/16", "172.64.0.0/13"},
		Ports:       []string{"udp:1194", "udp:51820", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "tunnelbear",
		Name:        "TunnelBear VPN",
		Group:       "vpn_proxy",
		Category:    "Privacy VPNs",
		Description: "TunnelBear Consumer VPN Service and Encrypted Tunnels",
		ASNs:        []int{16509},
		Subnets:     []string{"52.84.0.0/15", "54.230.0.0/16"},
		Ports:       []string{"udp:1194", "tcp:443"},
		Enabled:     true,
	},
	{
		ID:          "adguard_vpn",
		Name:        "AdGuard VPN",
		Group:       "vpn_proxy",
		Category:    "Privacy VPNs",
		Description: "AdGuard Proprietary Protocol Privacy VPN and Encrypted DNS",
		ASNs:        []int{13335},
		Subnets:     []string{"94.140.14.0/24", "94.140.15.0/24", "104.18.0.0/16"},
		Ports:       []string{"udp:443", "tcp:443", "udp:51820"},
		Enabled:     true,
	},
}

// Built-in Application Groups
var BuiltinApplicationGroups = []ApplicationGroup{
	{
		ID:          "group:ai",
		Name:        "AI & Productivity",
		Description: "Generative AI and assistant APIs (ChatGPT, Claude, Gemini, Copilot, Perplexity, Midjourney, Hugging Face, Mistral, Cohere, Suno)",
		AppIDs:      []string{"chatgpt", "claude", "gemini", "copilot", "perplexity", "midjourney", "huggingface", "mistral_ai", "cohere", "runway", "elevenlabs", "suno", "poe"},
	},
	{
		ID:          "group:social_media",
		Name:        "Social Media & Networks",
		Description: "Social platforms (Meta, TikTok, X/Twitter, Reddit, LinkedIn, Pinterest, Snapchat, Threads, Bluesky, Mastodon, VK, WeChat, Tinder, Bumble, Rumble)",
		AppIDs:      []string{"meta", "tiktok", "twitter", "reddit", "linkedin", "pinterest", "snapchat", "threads", "bluesky", "mastodon", "vk", "wechat", "tinder", "badoo", "bumble", "bereal", "clubhouse", "rumble", "truth_social", "line", "kakaotalk", "weibo"},
	},
	{
		ID:          "group:messaging",
		Name:        "Messaging & VoIP",
		Description: "All communication platforms (Telegram, WhatsApp, Discord, Signal, Viber, Zoom, Teams, Slack, Skype, Google Meet, Webex, Mattermost, Rocket.Chat, Matrix, Jitsi, TeamSpeak)",
		AppIDs:      []string{"telegram", "whatsapp", "discord", "signal", "viber", "zoom", "teams", "slack", "skype", "google_meet", "webex", "mattermost", "rocketchat", "matrix", "jitsi", "teamspeak", "mumble"},
	},
	{
		ID:          "group:streaming",
		Name:        "Media Streaming",
		Description: "Video and music streaming (Netflix, YouTube, Spotify, Twitch, Disney+, Prime Video, Apple Music, Max, Hulu, Crunchyroll, Pluto TV, Tubi, Plex, Peacock, Paramount+, DAZN, F1 TV, ERTflix, COSMOTE TV, Nova GO)",
		AppIDs:      []string{"netflix", "youtube", "spotify", "twitch", "disneyplus", "prime_video", "apple_media", "max", "hulu", "soundcloud", "deezer", "tidal", "dailymotion", "vimeo", "kick", "crunchyroll", "plutotv", "tubi", "plex", "peacock", "paramountplus", "dazn", "f1tv", "ertflix", "cosmotetv", "novago", "ant1plus", "bandcamp", "mixcloud", "pandora", "tunein", "audiomack"},
	},
	{
		ID:          "group:gaming",
		Name:        "Gaming & Game Launchers",
		Description: "Game distribution platforms and servers (Steam, Epic Games, Roblox, Riot Games, Blizzard, PlayStation, Xbox, Nintendo, EA Origin, Ubisoft, Minecraft, GeForce NOW, GOG, Supercell, Genshin Impact, PUBG, Warframe, Wargaming, War Thunder, Tarkov, Destiny 2, GTA Online)",
		AppIDs:      []string{"steam", "epic_games", "roblox", "riot_games", "blizzard", "playstation", "xbox", "nintendo", "ea_origin", "ubisoft", "minecraft", "geforce_now", "gog_galaxy", "itchio", "supercell", "genshin_impact", "pubg", "warframe", "wargaming", "war_thunder", "tarkov", "destiny", "square_enix", "rockstar", "bethesda"},
	},
	{
		ID:          "group:remote_access",
		Name:        "Remote Access & Administration",
		Description: "Remote desktop and admin tools (AnyDesk, TeamViewer, RustDesk, RDP, VNC, SSH, Telnet, LogMeIn, Chrome Remote Desktop, Splashtop)",
		AppIDs:      []string{"anydesk", "teamviewer", "rustdesk", "rdp", "vnc", "ssh", "telnet", "logmein", "chrome_remote_desktop", "splashtop"},
	},
	{
		ID:          "group:vpn_anonymizers",
		Name:        "VPNs, Privacy & Anonymizers",
		Description: "Anonymity networks, commercial VPNs and proxies (Tor, WireGuard, OpenVPN, IPsec, Cloudflare WARP, NordVPN, ExpressVPN, ProtonVPN, Surfshark, Shadowsocks, I2P, Mullvad, Windscribe, PIA, TunnelBear, AdGuard VPN)",
		AppIDs:      []string{"tor", "wireguard", "openvpn", "ipsec", "cloudflare_warp", "nordvpn", "expressvpn", "protonvpn", "surfshark", "shadowsocks", "i2p", "mullvad", "windscribe", "pia_vpn", "tunnelbear", "adguard_vpn"},
	},
	{
		ID:          "group:cloud_storage",
		Name:        "Cloud Storage & SaaS",
		Description: "Cloud storage, cloud platforms and developer SaaS (Google Drive, OneDrive, Dropbox, Box, MEGA, iCloud, AWS, Azure, GCP, Cloudflare, GitHub, GitLab, DigitalOcean, Hetzner, OVHcloud, Oracle Cloud, Docker Hub, npm, PyPI, Jira, Confluence, Notion, Asana, Trello, Figma, Canva, Adobe)",
		AppIDs:      []string{"google_drive", "onedrive", "dropbox", "box", "mega", "icloud", "aws", "azure", "gcp", "cloudflare", "github", "gitlab", "digitalocean", "hetzner", "ovhcloud", "oracle_cloud", "docker_hub", "npmjs", "pypi", "bitbucket", "jira_confluence", "notion", "asana", "trello", "figma", "canva", "adobe_creative_cloud"},
	},
	{
		ID:          "group:p2p",
		Name:        "P2P & File Sharing",
		Description: "Peer-to-peer file sharing and torrent protocols (BitTorrent, eMule, Soulseek, IPFS)",
		AppIDs:      []string{"bittorrent", "emule", "soulseek", "ipfs"},
	},
	{
		ID:          "group:crypto",
		Name:        "Crypto & Blockchain",
		Description: "Cryptocurrency networks, mining protocols and exchanges (Bitcoin, Ethereum, Monero, Stratum Mining, Binance, Coinbase, Kraken, KuCoin, Bybit, OKX, OpenSea, MetaMask)",
		AppIDs:      []string{"bitcoin", "ethereum", "monero", "stratum_mining", "binance", "coinbase", "kraken", "kucoin", "bybit", "okx", "opensea", "metamask_rpc"},
	},
	{
		ID:          "group:network_services",
		Name:        "Network Services & Diagnostics",
		Description: "Encrypted DNS, time protocols, diagnostics and modern web transports (DoH/DoT, NTP, Speedtest, QUIC/HTTP3)",
		AppIDs:      []string{"doh_dot", "ntp", "speedtest", "quic_http3"},
	},
}

// NormalizeAppIdentifier normalizes single or comma-separated application/group identifiers into a canonical sorted comma-separated string
func NormalizeAppIdentifier(identifier string) string {
	identifier = strings.TrimPrefix(identifier, "!")
	parts := strings.FieldsFunc(identifier, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	})
	if len(parts) == 0 {
		return ""
	}
	var cleaned []string
	seen := make(map[string]bool)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(p, "!")
		p = strings.TrimPrefix(p, "app:")
		p = strings.TrimPrefix(p, "app_")
		if p != "" && !seen[p] {
			seen[p] = true
			cleaned = append(cleaned, p)
		}
	}
	sort.Strings(cleaned)
	return strings.Join(cleaned, ",")
}

// GetAppIPSetName generates a consistent Linux IPSet name for an application, group, or combination
func GetAppIPSetName(identifier string) string {
	norm := NormalizeAppIdentifier(identifier)
	if norm == "" {
		return "dt_ap_none"
	}
	return "dt_ap_" + listToken(norm)
}

// ApplicationManager handles persistence and ipset synchronization for application control
type ApplicationManager struct {
	mu           sync.RWMutex
	applications []Application
	groups       []ApplicationGroup

	syncMu       sync.RWMutex
	syncProgress AppSyncProgress
}

var (
	appMgrInstance *ApplicationManager
	appMgrOnce     sync.Once
)

func GetApplicationManager() *ApplicationManager {
	appMgrOnce.Do(func() {
		appMgrInstance = &ApplicationManager{
			applications: make([]Application, len(BuiltinApplications)),
			groups:       make([]ApplicationGroup, len(BuiltinApplicationGroups)),
		}
		copy(appMgrInstance.applications, BuiltinApplications)
		copy(appMgrInstance.groups, BuiltinApplicationGroups)
		appMgrInstance.load()
	})
	return appMgrInstance
}

func (m *ApplicationManager) load() {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := os.ReadFile(ApplicationsConfigFile)
	if err != nil {
		return
	}

	var stored ApplicationsData
	if err := json.Unmarshal(data, &stored); err == nil {
		if len(stored.Applications) > 0 {
			// Merge custom apps with built-in
			customMap := make(map[string]Application)
			for _, app := range stored.Applications {
				if app.Custom {
					customMap[app.ID] = app
				}
			}
			for _, customApp := range customMap {
				m.applications = append(m.applications, customApp)
			}
		}
		if len(stored.Groups) > 0 {
			for _, grp := range stored.Groups {
				if grp.Custom {
					m.groups = append(m.groups, grp)
				}
			}
		}
	}
}

func (m *ApplicationManager) saveLocked() error {
	_ = os.MkdirAll(filepath.Dir(ApplicationsConfigFile), 0755)
	data := ApplicationsData{
		Applications: m.applications,
		Groups:       m.groups,
	}
	bytes, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(ApplicationsConfigFile, bytes, 0644)
}

func (m *ApplicationManager) ListApplications() []Application {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Application, len(m.applications))
	copy(res, m.applications)
	return res
}

func (m *ApplicationManager) ListGroups() []ApplicationGroup {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]ApplicationGroup, len(m.groups))
	copy(res, m.groups)
	return res
}

func (m *ApplicationManager) SaveApplication(app Application) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if app.ID == "" {
		app.ID = strings.ToLower(strings.ReplaceAll(app.Name, " ", "-"))
	}
	app.Custom = true

	found := false
	for i, existing := range m.applications {
		if existing.ID == app.ID {
			m.applications[i] = app
			found = true
			break
		}
	}
	if !found {
		m.applications = append(m.applications, app)
	}

	if err := m.saveLocked(); err != nil {
		return err
	}

	return m.syncIPSetsLocked()
}

func (m *ApplicationManager) DeleteApplication(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	newApps := make([]Application, 0, len(m.applications))
	for _, app := range m.applications {
		if app.ID != id || !app.Custom {
			newApps = append(newApps, app)
		}
	}
	m.applications = newApps

	if err := m.saveLocked(); err != nil {
		return err
	}

	return m.syncIPSetsLocked()
}

func (m *ApplicationManager) SaveGroup(grp ApplicationGroup) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if grp.ID == "" {
		grp.ID = "group:" + strings.ToLower(strings.ReplaceAll(grp.Name, " ", "-"))
	}
	if !strings.HasPrefix(grp.ID, "group:") {
		grp.ID = "group:" + grp.ID
	}
	grp.Custom = true

	found := false
	for i, existing := range m.groups {
		if existing.ID == grp.ID {
			m.groups[i] = grp
			found = true
			break
		}
	}
	if !found {
		m.groups = append(m.groups, grp)
	}

	if err := m.saveLocked(); err != nil {
		return err
	}

	return m.syncIPSetsLocked()
}

func (m *ApplicationManager) DeleteGroup(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	newGrps := make([]ApplicationGroup, 0, len(m.groups))
	for _, grp := range m.groups {
		if grp.ID != id || !grp.Custom {
			newGrps = append(newGrps, grp)
		}
	}
	m.groups = newGrps

	if err := m.saveLocked(); err != nil {
		return err
	}

	return m.syncIPSetsLocked()
}

// resolveSubnetsLocked gathers all CIDR subnets for a given application ID, group ID, or comma-separated list
func (m *ApplicationManager) resolveSubnetsLocked(id string) []string {
	cleanID := strings.TrimPrefix(id, "!")
	items := strings.FieldsFunc(cleanID, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	})
	if len(items) == 0 {
		return nil
	}

	var combined []string
	seen := make(map[string]bool)

	for _, rawItem := range items {
		item := strings.TrimSpace(rawItem)
		item = strings.TrimPrefix(item, "!")
		item = strings.TrimPrefix(item, "app:")
		item = strings.TrimPrefix(item, "app_")
		if item == "" {
			continue
		}

		// Check if identifier is an Application Group
		if strings.HasPrefix(item, "group:") {
			for _, grp := range m.groups {
				if grp.ID == item || "group:"+grp.Name == item || grp.Name == strings.TrimPrefix(item, "group:") {
					for _, appID := range grp.AppIDs {
						for _, app := range m.applications {
							if app.ID == appID || app.Name == appID {
								for _, sub := range app.Subnets {
									if !seen[sub] {
										seen[sub] = true
										combined = append(combined, sub)
									}
								}
							}
						}
					}
				}
			}
			continue
		}

		// Single Application
		for _, app := range m.applications {
			if app.ID == item || strings.ToLower(app.Name) == strings.ToLower(item) {
				for _, sub := range app.Subnets {
					if !seen[sub] {
						seen[sub] = true
						combined = append(combined, sub)
					}
				}
			}
		}
	}

	return combined
}

// ResolveSubnetsForIdentifier gathers all CIDR subnets for a given application ID or group ID
func (m *ApplicationManager) ResolveSubnetsForIdentifier(id string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.resolveSubnetsLocked(id)
}

// SyncIPSets ensures kernel ipset structures exist for all defined applications and groups
func (m *ApplicationManager) SyncIPSets(referencedAppStrings ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.syncIPSetsLocked(referencedAppStrings...)
}

func (m *ApplicationManager) syncIPSetsLocked(referencedAppStrings ...string) error {
	// 1. Sync individual applications
	for _, app := range m.applications {
		setName := GetAppIPSetName(app.ID)
		if len(app.Subnets) == 0 {
			continue
		}
		if err := replaceSet(setName, "inet", app.Subnets); err != nil {
			// Best effort logging if ipset command fails
			_ = exec.Command("ipset", "create", setName, "hash:net", "-exist").Run()
			for _, sub := range app.Subnets {
				_ = exec.Command("ipset", "add", setName, sub, "-exist").Run()
			}
		}
	}

	// 2. Sync application groups
	for _, grp := range m.groups {
		setName := GetAppIPSetName(grp.ID)
		var combined []string
		seen := make(map[string]bool)
		for _, appID := range grp.AppIDs {
			for _, app := range m.applications {
				if app.ID == appID {
					for _, sub := range app.Subnets {
						if !seen[sub] {
							seen[sub] = true
							combined = append(combined, sub)
						}
					}
				}
			}
		}
		if len(combined) > 0 {
			if err := replaceSet(setName, "inet", combined); err != nil {
				_ = exec.Command("ipset", "create", setName, "hash:net", "-exist").Run()
				for _, sub := range combined {
					_ = exec.Command("ipset", "add", setName, sub, "-exist").Run()
				}
			}
		}
	}

	// 3. Sync referenced multi-app or composite rule sets
	for _, ref := range referencedAppStrings {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		setName := GetAppIPSetName(ref)
		subnets := m.resolveSubnetsLocked(ref)
		if len(subnets) > 0 {
			if err := replaceSet(setName, "inet", subnets); err != nil {
				_ = exec.Command("ipset", "create", setName, "hash:net", "-exist").Run()
				for _, sub := range subnets {
					_ = exec.Command("ipset", "add", setName, sub, "-exist").Run()
				}
			}
		}
	}

	return nil
}

// ValidateApplicationIdentifier verifies if an app or group exists
func (m *ApplicationManager) ValidateApplicationIdentifier(id string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cleanID := strings.TrimPrefix(id, "!")
	items := strings.FieldsFunc(cleanID, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	})
	if len(items) == 0 {
		return false
	}

	for _, rawItem := range items {
		item := strings.TrimSpace(rawItem)
		item = strings.TrimPrefix(item, "!")
		item = strings.TrimPrefix(item, "app:")
		item = strings.TrimPrefix(item, "app_")
		if item == "" {
			continue
		}
		found := false
		for _, app := range m.applications {
			if app.ID == item || strings.ToLower(app.Name) == strings.ToLower(item) {
				found = true
				break
			}
		}
		if !found {
			for _, grp := range m.groups {
				if grp.ID == item || "group:"+grp.Name == item || grp.Name == strings.TrimPrefix(item, "group:") {
					found = true
					break
				}
			}
		}
		if !found {
			return false
		}
	}
	return true
}
