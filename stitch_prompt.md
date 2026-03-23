# Stitch Prompt — Paste this into stitch.withgoogle.com

Design a modern, professional web application for SOC (Security Operations Center) analysts called "IP Investigator". Clean, professional look with light and dark mode support. The accent color is green throughout.

## Theme: Light & Dark Mode
- **Light mode** (default): White background (#ffffff), light gray cards (#f8fafc), dark text (#1e293b), green accent (#22c55e / #16a34a)
- **Dark mode**: Dark background (#0f172a), dark cards (#1e293b), light text (#e2e8f0), green accent (#4ade80 / #22c55e)
- A sun/moon toggle button in the navbar to switch between modes
- All buttons, links, progress bars, and active elements use the green accent color
- Table alternating rows: light mode (#ffffff / #f0fdf4), dark mode (#1e293b / #1a2e1a)

## Page 1: Login Page
- Centered card with the app logo/title "IP Investigator" and a shield icon in green
- Subtitle: "SOC Analyst IP Investigation Tool"
- A "Sign in with Google" button (standard Google branding)
- Respects light/dark mode

## Page 2: Main Dashboard (after login)
- **Top navbar**: Shows "IP Investigator" logo on the left, a light/dark mode toggle, user avatar + name + "Logout" button on the right. A gear icon to open settings.
- **Settings panel** (collapsible sidebar or modal): Two input fields labeled "VirusTotal API Key" and "AbuseIPDB API Key" with a "Save Keys" button. A note: "Optional — provide your own API keys for inline reputation scores."
- **Main content area**:
  - A large textarea (min 6 rows) with placeholder text: "Paste your IPs here... (any format: comma-separated, one per line, mixed with text)"
  - A prominent green "Analyze" button with a magnifying glass icon next to the textarea
  - Below: a green progress bar (hidden by default)
  - Below: a results section with a clean data table:
    - Table headers: IP Address | Reverse DNS | Country | Region | City | Zip Code | Timezone | ISP | ASN | Org | VirusTotal | AbuseIPDB
    - The VirusTotal and AbuseIPDB columns contain clickable green link icons/buttons
    - Table rows have alternating row colors for readability
  - Above the table: two action buttons — "Copy Table" (clipboard icon) and "Export CSV" (download icon), styled with green accents
- Font: Inter or system sans-serif
- Responsive layout that works on desktop and tablet
