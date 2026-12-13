using System.Collections.Generic;
using CrosopideBlocker.Core.Models;

namespace CrosopideBlocker.Core.Data;

/// <summary>
/// Provides the built-in catalog of entertainment, social media, messaging, and gaming platforms
/// along with their service domains, CDNs, and desktop executable names.
/// </summary>
public static class PlatformCatalog
{
    public static class Categories
    {
        public const string PriorityPlatforms = "Priority Platforms";
        public const string VideoEntertainment = "Video & Entertainment";
        public const string SocialMedia = "Social Media";
        public const string MessagingCommunication = "Messaging & Communication";
        public const string GamingEntertainment = "Gaming & Entertainment";
        public const string CustomBlocking = "Custom Blocking";
    }

    public static IReadOnlyList<PlatformDefinition> GetDefaultPlatforms() => new List<PlatformDefinition>
    {
        // Priority Platforms (Top Access)
        new()
        {
            Id = "youtube", Name = "YouTube", Category = Categories.PriorityPlatforms,
            IconGlyph = "▶", AccentColor = "#EF4444",
            Domains = new()
            {
                "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
                "youtubei.googleapis.com", "youtube.googleapis.com", "jnn-pa.googleapis.com",
                "yt3.ggpht.com", "yt4.ggpht.com", "yt3.googleusercontent.com",
                "youtube-nocookie.com", "m.youtube.com", "tv.youtube.com", "kids.youtube.com",
                "studio.youtube.com", "accounts.youtube.com", "suggestqueries-clients6.youtube.com",
                "youtube-ui.l.google.com", "wide-youtube.l.google.com", "ytimg.l.google.com",
                "redirector.googlevideo.com", "manifest.googlevideo.com"
            },
            ExecutableNames = new()
        },
        new()
        {
            Id = "youtube_mirrors", Name = "YouTube Mirrors & Unofficial Streaming", Category = Categories.PriorityPlatforms,
            IconGlyph = "YT*", AccentColor = "#F43F5E",
            Domains = new()
            {
                "yewtu.be", "invidious.io", "invidious.snopyta.org", "invidious.fdn.fr", "invidious.nerdvpn.de",
                "inv.nadeko.net", "invidious.privacyredirect.com", "redirect.invidious.io",
                "piped.video", "pipedapi.kavin.rocks", "piped.kavin.rocks", "piped.tokhmi.xyz",
                "y2mate.com", "savefrom.net", "ssyoutube.com", "yt1s.com", "ytmp3.cc", "loader.to",
                "clipconverter.cc", "genyoutube.net", "keepvid.pro", "9xbuddy.com", "viewpure.com",
                "safeshare.tv", "tubidy.ws", "yout.com"
            },
            ExecutableNames = new()
        },
        new()
        {
            Id = "instagram", Name = "Instagram", Category = Categories.PriorityPlatforms,
            IconGlyph = "IG", AccentColor = "#E11D48",
            Domains = new() { "instagram.com", "cdninstagram.com", "ig.me", "i.instagram.com", "graph.instagram.com" },
            ExecutableNames = new() { "Instagram.exe" }
        },
        new()
        {
            Id = "whatsapp", Name = "WhatsApp", Category = Categories.PriorityPlatforms,
            IconGlyph = "WA", AccentColor = "#22C55E",
            Domains = new() { "whatsapp.com", "web.whatsapp.com", "whatsapp.net", "wa.me", "static.whatsapp.net" },
            ExecutableNames = new() { "WhatsApp.exe", "WhatsApp.Root.exe" }
        },
        new()
        {
            Id = "netflix", Name = "Netflix", Category = Categories.PriorityPlatforms,
            IconGlyph = "N", AccentColor = "#DC2626",
            Domains = new() { "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "nflxso.net", "fast.com" },
            ExecutableNames = new() { "Netflix.exe" }
        },
        new()
        {
            Id = "jiocinema_hotstar", Name = "JioCinema / JioHotstar", Category = Categories.PriorityPlatforms,
            IconGlyph = "JH", AccentColor = "#EC4899",
            Domains = new() { "jiocinema.com", "hotstar.com", "jiohotstar.com", "media.jiocinema.com", "jiocinema.akamaized.net", "hses.akamaized.net", "star.hotstar.com", "api.hotstar.com" },
            ExecutableNames = new()
        },

        // Video & Entertainment
        new()
        {
            Id = "youtube_music", Name = "YouTube Music", Category = Categories.VideoEntertainment,
            IconGlyph = "♫", AccentColor = "#F97316",
            Domains = new() { "music.youtube.com", "googlevideo.com", "ytimg.com", "youtubei.googleapis.com" },
            ExecutableNames = new()
        },
        new()
        {
            Id = "prime_video", Name = "Amazon Prime Video", Category = Categories.VideoEntertainment,
            IconGlyph = "P", AccentColor = "#0EA5E9",
            Domains = new() { "primevideo.com", "amazonvideo.com", "pv-cdn.net", "aiv-cdn.net", "aiv-delivery.net", "atv-ps.amazon.com" },
            ExecutableNames = new() { "PrimeVideo.exe" }
        },
        new()
        {
            Id = "disney_plus", Name = "Disney+", Category = Categories.VideoEntertainment,
            IconGlyph = "D+", AccentColor = "#2563EB",
            Domains = new() { "disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com", "disney.api.edge.bamgrid.com" },
            ExecutableNames = new() { "DisneyPlus.exe" }
        },
        new()
        {
            Id = "twitch", Name = "Twitch", Category = Categories.VideoEntertainment,
            IconGlyph = "T", AccentColor = "#8B5CF6",
            Domains = new() { "twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "gql.twitch.tv" },
            ExecutableNames = new() { "Twitch.exe", "TwitchStudio.exe" }
        },
        new()
        {
            Id = "spotify", Name = "Spotify", Category = Categories.VideoEntertainment,
            IconGlyph = "S", AccentColor = "#22C55E",
            Domains = new() { "spotify.com", "open.spotify.com", "scdn.co", "spoti.fi", "spotifycdn.com", "apresolve.spotify.com" },
            ExecutableNames = new() { "Spotify.exe" }
        },

        // Social Media
        new()
        {
            Id = "facebook", Name = "Facebook", Category = Categories.SocialMedia,
            IconGlyph = "f", AccentColor = "#3B82F6",
            Domains = new() { "facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "facebook.net", "m.facebook.com", "web.facebook.com" },
            ExecutableNames = new() { "Facebook.exe" }
        },
        new()
        {
            Id = "threads", Name = "Threads", Category = Categories.SocialMedia,
            IconGlyph = "@", AccentColor = "#94A3B8",
            Domains = new() { "threads.net", "threads.com" },
            ExecutableNames = new()
        },
        new()
        {
            Id = "x_twitter", Name = "X (Twitter)", Category = Categories.SocialMedia,
            IconGlyph = "X", AccentColor = "#CBD5E1",
            Domains = new() { "x.com", "twitter.com", "twimg.com", "t.co", "api.x.com", "api.twitter.com", "abs.twimg.com", "pbs.twimg.com" },
            ExecutableNames = new() { "Twitter.exe" }
        },
        new()
        {
            Id = "snapchat", Name = "Snapchat", Category = Categories.SocialMedia,
            IconGlyph = "SC", AccentColor = "#EAB308",
            Domains = new() { "snapchat.com", "web.snapchat.com", "sc-cdn.net", "snap-dev.net", "snapkit.com", "feelinsonice.com" },
            ExecutableNames = new() { "Snapchat.exe" }
        },
        new()
        {
            Id = "pinterest", Name = "Pinterest", Category = Categories.SocialMedia,
            IconGlyph = "P", AccentColor = "#E11D48",
            Domains = new() { "pinterest.com", "pinimg.com", "pin.it" },
            ExecutableNames = new() { "Pinterest.exe" }
        },
        new()
        {
            Id = "reddit", Name = "Reddit", Category = Categories.SocialMedia,
            IconGlyph = "R", AccentColor = "#F97316",
            Domains = new() { "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "v.redd.it", "i.redd.it", "old.reddit.com" },
            ExecutableNames = new()
        },
        new()
        {
            Id = "tiktok", Name = "TikTok", Category = Categories.SocialMedia,
            IconGlyph = "TT", AccentColor = "#06B6D4",
            Domains = new() { "tiktok.com", "tiktokcdn.com", "tiktokv.com", "musical.ly", "byteoversea.com", "tiktokcdn-us.com" },
            ExecutableNames = new() { "TikTok.exe" }
        },

        // Messaging & Communication
        new()
        {
            Id = "telegram", Name = "Telegram", Category = Categories.MessagingCommunication,
            IconGlyph = "TG", AccentColor = "#38BDF8",
            Domains = new() { "telegram.org", "web.telegram.org", "t.me", "telegram.me", "tdesktop.com", "telesco.pe" },
            ExecutableNames = new() { "Telegram.exe" }
        },
        new()
        {
            Id = "discord", Name = "Discord", Category = Categories.MessagingCommunication,
            IconGlyph = "DC", AccentColor = "#6366F1",
            Domains = new() { "discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media", "gateway.discord.gg", "cdn.discordapp.com" },
            ExecutableNames = new() { "Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe" }
        },
        new()
        {
            Id = "messenger", Name = "Messenger", Category = Categories.MessagingCommunication,
            IconGlyph = "M", AccentColor = "#3B82F6",
            Domains = new() { "messenger.com", "m.me", "fbmessenger.com", "edge-chat.messenger.com" },
            ExecutableNames = new() { "Messenger.exe" }
        },
        new()
        {
            Id = "snapchat_msg", Name = "Snapchat (Messaging)", Category = Categories.MessagingCommunication,
            IconGlyph = "SC", AccentColor = "#FACC15",
            Domains = new() { "snapchat.com", "web.snapchat.com", "sc-cdn.net", "snap-dev.net", "feelinsonice.com" },
            ExecutableNames = new() { "Snapchat.exe" }
        },

        // Gaming & Entertainment
        new()
        {
            Id = "steam", Name = "Steam", Category = Categories.GamingEntertainment,
            IconGlyph = "ST", AccentColor = "#1D4ED8",
            Domains = new() { "steampowered.com", "store.steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "s.team" },
            ExecutableNames = new() { "steam.exe", "steamwebhelper.exe", "GameOverlayUI.exe" }
        },
        new()
        {
            Id = "epic_games", Name = "Epic Games", Category = Categories.GamingEntertainment,
            IconGlyph = "EG", AccentColor = "#64748B",
            Domains = new() { "epicgames.com", "store.epicgames.com", "ol.epicgames.com", "unrealengine.com", "epicgames.dev" },
            ExecutableNames = new() { "EpicGamesLauncher.exe", "EpicWebHelper.exe" }
        },
        new()
        {
            Id = "roblox", Name = "Roblox", Category = Categories.GamingEntertainment,
            IconGlyph = "RB", AccentColor = "#EF4444",
            Domains = new() { "roblox.com", "www.roblox.com", "rbxcdn.com", "robloxlabs.com", "apis.roblox.com" },
            ExecutableNames = new() { "RobloxPlayerBeta.exe", "RobloxStudioBeta.exe", "RobloxPlayerLauncher.exe" }
        },
        new()
        {
            Id = "riot_games", Name = "Riot Games", Category = Categories.GamingEntertainment,
            IconGlyph = "RG", AccentColor = "#DC2626",
            Domains = new() { "riotgames.com", "riotcdn.net", "leagueoflegends.com", "playvalorant.com", "auth.riotgames.com" },
            ExecutableNames = new() { "RiotClientServices.exe", "RiotClientUx.exe", "Valorant.exe", "LeagueClient.exe" }
        },
        new()
        {
            Id = "other_gaming", Name = "Other Gaming Platforms (Battle.net / EA / Ubisoft)", Category = Categories.GamingEntertainment,
            IconGlyph = "GM", AccentColor = "#8B5CF6",
            Domains = new() { "battle.net", "blizzard.com", "ea.com", "origin.com", "ubisoft.com", "ubi.com" },
            ExecutableNames = new() { "Battle.net.exe", "EADesktop.exe", "Origin.exe", "upc.exe", "UbisoftConnect.exe" }
        }
    };
}
