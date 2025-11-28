import ipaddress
import re
import socket
import requests
from bs4 import BeautifulSoup
from googlesearch import search
import whois
from datetime import date
from urllib.parse import urlparse

class FeatureExtraction:
    def __init__(self, url):
        self.url = url
        self.domain = ""
        self.whois_response = None
        self.parsed_url = None
        self.response = None
        self.soup = None
        self.features = []

        # معالجة URL
        try:
            self.parsed_url = urlparse(url)
            self.domain = self.parsed_url.netloc
        except:
            self.parsed_url = None

        # إرسال طلب HTTP
        try:
            self.response = requests.get(url, timeout=5)
            self.soup = BeautifulSoup(self.response.text, 'html.parser')
        except:
            self.response = None
            self.soup = None

        # الحصول على معلومات WHOIS
        try:
            if self.domain:
                self.whois_response = whois.whois(self.domain)
        except:
            self.whois_response = None

        # استخراج الميزات
        self.features = [
            self.UsingIp(),
            self.longUrl(),
            self.shortUrl(),
            self.symbol(),
            self.redirecting(),
            self.prefixSuffix(),
            self.SubDomains(),
            self.Https(),
            self.DomainRegLen(),
            self.Favicon(),
            self.NonStdPort(),
            self.HTTPSDomainURL(),
            self.RequestURL(),
            self.AnchorURL(),
            self.LinksInScriptTags(),
            self.ServerFormHandler(),
            self.InfoEmail(),
            self.AbnormalURL(),
            self.WebsiteForwarding(),
            self.StatusBarCust(),
            self.DisableRightClick(),
            self.UsingPopupWindow(),
            self.IframeRedirection(),
            self.AgeofDomain(),
            self.DNSRecording(),
            self.WebsiteTraffic(),
            self.PageRank(),
            self.GoogleIndex(),
            self.LinksPointingToPage(),
            self.StatsReport()
        ]

    # 1. UsingIp
    def UsingIp(self):
        try:
            ipaddress.ip_address(self.url)
            return 0  # Changed from -1 to 0
        except:
            return 1

    # 2. longUrl
    def longUrl(self):
        if len(self.url) < 54:
            return 1
        elif 54 <= len(self.url) <= 75:
            return 0
        return 0  # Changed from -1 to 0

    # 3. shortUrl
    def shortUrl(self):
        pattern = r'bit\.ly|goo\.gl|tinyurl|ow\.ly|t\.co'
        if re.search(pattern, self.url):
            return 0  # Changed from -1 to 0
        return 1

    # 4. Symbol @
    def symbol(self):
        return 0 if "@" in self.url else 1  # Changed from -1 to 0

    # 5. Redirecting //
    def redirecting(self):
        return 0 if self.url.rfind("//") > 6 else 1  # Changed from -1 to 0

    # 6. prefixSuffix
    def prefixSuffix(self):
        return 0 if "-" in self.domain else 1  # Changed from -1 to 0

    # 7. SubDomains
    def SubDomains(self):
        dot_count = self.domain.count(".")
        if dot_count == 1:
            return 1
        elif dot_count == 2:
            return 0
        return 0  # Changed from -1 to 0

    # 8. HTTPS
    def Https(self):
        return 1 if self.parsed_url and self.parsed_url.scheme == "https" else 0  # Changed from -1 to 0

    # 9. DomainRegLen
    def DomainRegLen(self):
        try:
            if not self.whois_response:
                return 0  # Changed from -1 to 0
            creation = self.whois_response.creation_date
            expiration = self.whois_response.expiration_date
            if isinstance(creation, list):
                creation = creation[0]
            if isinstance(expiration, list):
                expiration = expiration[0]
            age_months = (expiration.year - creation.year) * 12 + (expiration.month - creation.month)
            return 1 if age_months >= 12 else 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 10. Favicon
    def Favicon(self):
        try:
            if not self.soup:
                return 0  # Changed from -1 to 0
            for link in self.soup.find_all('link', href=True):
                if self.url in link['href'] or self.domain in link['href']:
                    return 1
            return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 11. NonStdPort
    def NonStdPort(self):
        return 0 if ":" in self.domain else 1  # Changed from -1 to 0

    # 12. HTTPSDomainURL
    def HTTPSDomainURL(self):
        return 0 if "https" in self.domain else 1  # Changed from -1 to 0

    # 13. RequestURL
    def RequestURL(self):
        try:
            if not self.soup:
                return 0  # Changed from -1 to 0
            i, success = 0, 0
            for tag in self.soup.find_all(['img','audio','embed','iframe'], src=True):
                dots = tag['src'].count(".")
                if self.url in tag['src'] or self.domain in tag['src'] or dots == 1:
                    success += 1
                i += 1
            percentage = success / float(i) * 100 if i != 0 else 0
            if percentage < 22.0: return 1
            elif 22.0 <= percentage < 61.0: return 0
            else: return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 14. AnchorURL
    def AnchorURL(self):
        try:
            if not self.soup:
                return 0  # Changed from -1 to 0
            i, unsafe = 0, 0
            for a in self.soup.find_all('a', href=True):
                href = a['href'].lower()
                if "#" in href or "javascript" in href or "mailto" in href or not (self.url in href or self.domain in href):
                    unsafe += 1
                i += 1
            percentage = unsafe / float(i) * 100 if i != 0 else 0
            if percentage < 31.0: return 1
            elif 31.0 <= percentage < 67.0: return 0
            else: return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 15. LinksInScriptTags
    def LinksInScriptTags(self):
        try:
            if not self.soup:
                return 0  # Changed from -1 to 0
            i, success = 0, 0
            for tag in self.soup.find_all(['link','script'], href=True, src=True):
                src = tag.get('href') or tag.get('src')
                if src:
                    dots = src.count(".")
                    if self.url in src or self.domain in src or dots == 1:
                        success += 1
                    i += 1
            percentage = success / float(i) * 100 if i != 0 else 0
            if percentage < 17.0: return 1
            elif 17.0 <= percentage < 81.0: return 0
            else: return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 16. ServerFormHandler
    def ServerFormHandler(self):
        try:
            if not self.soup:
                return 0  # Changed from -1 to 0
            forms = self.soup.find_all('form', action=True)
            if len(forms) == 0:
                return 1
            for form in forms:
                action = form['action']
                if action in ["", "about:blank"]:
                    return 0  # Changed from -1 to 0
                elif self.url not in action and self.domain not in action:
                    return 0
            return 1
        except:
            return 0  # Changed from -1 to 0

    # 17. InfoEmail
    def InfoEmail(self):
        try:
            if self.response and re.search(r"mailto:", self.response.text, re.I):
                return 0  # Changed from -1 to 0
            return 1
        except:
            return 0  # Changed from -1 to 0

    # 18. AbnormalURL
    def AbnormalURL(self):
        try:
            if self.response and str(self.response.text) == str(self.whois_response):
                return 1
            return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 19. WebsiteForwarding
    def WebsiteForwarding(self):
        try:
            if self.response and len(self.response.history) <= 1:
                return 1
            elif len(self.response.history) <= 4:
                return 0
            else:
                return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 20. StatusBarCust
    def StatusBarCust(self):
        try:
            if self.response and re.search(r"<script>.+onmouseover.+</script>", self.response.text):
                return 1
            return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 21. DisableRightClick
    def DisableRightClick(self):
        try:
            if self.response and re.search(r"event.button ?== ?2", self.response.text):
                return 1
            return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 22. UsingPopupWindow
    def UsingPopupWindow(self):
        try:
            if self.response and re.search(r"alert\(", self.response.text):
                return 1
            return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 23. IframeRedirection
    def IframeRedirection(self):
        try:
            if self.response and re.search(r"<iframe>|<frameBorder>", self.response.text, re.I):
                return 1
            return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 24. AgeofDomain
    def AgeofDomain(self):
        try:
            if not self.whois_response:
                return 0  # Changed from -1 to 0
            creation_date = self.whois_response.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            today = date.today()
            age_months = (today.year - creation_date.year) * 12 + (today.month - creation_date.month)
            return 1 if age_months >= 6 else 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 25. DNSRecording
    def DNSRecording(self):
        try:
            if not self.whois_response:
                return 0  # Changed from -1 to 0
            creation_date = self.whois_response.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            today = date.today()
            age_months = (today.year - creation_date.year) * 12 + (today.month - creation_date.month)
            return 1 if age_months >= 6 else 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 26. WebsiteTraffic
    def WebsiteTraffic(self):
        try:
            rank = BeautifulSoup(
                requests.get("http://data.alexa.com/data?cli=10&dat=s&url=" + self.url).text,
                "xml"
            ).find("REACH")['RANK']
            return 1 if int(rank) < 100000 else 0
        except:
            return 0  # Changed from -1 to 0

    # 27. PageRank
    def PageRank(self):
        try:
            response = requests.post("https://www.checkpagerank.net/index.php", {"name": self.domain})
            rank = re.findall(r"Global Rank: ([0-9]+)", response.text)
            if rank and 0 < int(rank[0]) < 100000:
                return 1
            return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 28. GoogleIndex
    def GoogleIndex(self):
        try:
            results = list(search(self.url, num_results=5))
            return 1 if results else 0  # Changed from -1 to 0
        except:
            return 1

    # 29. LinksPointingToPage
    def LinksPointingToPage(self):
        try:
            if not self.response:
                return 0  # Changed from -1 to 0
            number_of_links = len(re.findall(r"<a href=", self.response.text, re.I))
            if number_of_links == 0:
                return 1
            elif number_of_links <= 2:
                return 0
            else:
                return 0  # Changed from -1 to 0
        except:
            return 0  # Changed from -1 to 0

    # 30. StatsReport
    def StatsReport(self):
        try:
            url_match = re.search(
                r'at\.ua|usa\.cc|baltazarpresentes\.com\.br|pe\.hu|esy\.es|hol\.es|sweddy\.com|myjino\.ru|96\.lt|ow\.ly', self.url
            )
            ip_address = socket.gethostbyname(self.domain)
            ip_match = re.search(
                r'146\.112\.61\.108|213\.174\.157\.151|121\.50\.168\.88|192\.185\.217\.116', ip_address
            )
            if url_match or ip_match:
                return 0  # Changed from -1 to 0
            return 1
        except:
            return 1

    # إرجاع قائمة الميزات
    def getFeaturesList(self):
        return self.features