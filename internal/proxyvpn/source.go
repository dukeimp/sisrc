package proxyvpn

import (
	"net/url"
	"strings"
)

// NormalizeSourceURL converts common repository page URLs to their raw content
// equivalents, the independently useful part of SISRC's subscription loader.
func NormalizeSourceURL(raw string) string {
	text := strings.TrimSpace(raw)
	u, err := url.Parse(text)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return text
	}
	switch strings.ToLower(u.Hostname()) {
	case "github.com", "www.github.com":
		parts := splitPath(u.Path)
		if len(parts) >= 5 && (parts[2] == "blob" || parts[2] == "raw") && !strings.EqualFold(parts[3], "HEAD") {
			return "https://raw.githubusercontent.com/" + parts[0] + "/" + parts[1] + "/" + parts[3] + "/" + strings.Join(parts[4:], "/")
		}
	case "gist.github.com", "www.gist.github.com":
		parts := splitPath(u.Path)
		if len(parts) >= 2 && !strings.EqualFold(parts[1], "raw") {
			return "https://gist.githubusercontent.com/" + parts[0] + "/" + parts[1] + "/raw"
		}
	}
	if strings.Contains(u.Path, "/-/blob/") {
		copy := *u
		copy.Path = strings.Replace(copy.Path, "/-/blob/", "/-/raw/", 1)
		return copy.String()
	}
	return text
}

// SourceFallbacks returns mirror URLs for subscription sources that are often
// blocked or reset on direct connections (notably raw.githubusercontent.com).
// The original source is always tried first; callers use these only after it
// fails.
func SourceFallbacks(source string) []string {
	u, err := url.Parse(strings.TrimSpace(source))
	if err != nil || u.Host == "" {
		return nil
	}
	switch strings.ToLower(u.Hostname()) {
	case "raw.githubusercontent.com":
		parts := strings.SplitN(strings.TrimPrefix(u.Path, "/"), "/", 4)
		if len(parts) < 4 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
			return nil
		}
		owner, repo, ref, filePath := parts[0], parts[1], parts[2], parts[3]
		raw := "https://raw.githubusercontent.com/" + owner + "/" + repo + "/" + ref + "/" + filePath
		return []string{
			"https://fastly.jsdelivr.net/gh/" + owner + "/" + repo + "@" + ref + "/" + filePath,
			"https://cdn.jsdelivr.net/gh/" + owner + "/" + repo + "@" + ref + "/" + filePath,
			"https://gh-proxy.com/" + raw,
		}
	case "gist.githubusercontent.com":
		return []string{"https://gh-proxy.com/" + u.String()}
	}
	return nil
}

func splitPath(path string) []string {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

func LooksLikeHTML(body string) bool {
	text := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if len(text) > 4096 {
		text = text[:4096]
	}
	lower := strings.ToLower(text)
	return strings.HasPrefix(lower, "<!doctype") || strings.HasPrefix(lower, "<html") || strings.Contains(lower, "<head") || strings.Contains(lower, "<body")
}
