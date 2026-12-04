"""
Name: Luke Shelly
Program: ShellyLA02.py
Class: CSEC 1437

Purpose:
This program combines Assignment 1 network and log tools with the
HTML, CISA, and XML tools from Lab 12. It also includes system
information, API data, and image metadata tools.

The program uses simple menus and classes to keep each tool organized.
"""

import ipaddress
import socket
import os
import json
import csv
import random
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET
import platform
from pathlib import Path
from datetime import datetime
from html.parser import HTMLParser

try:
    import psutil
except ImportError:
    psutil = None

try:
    from exif import Image
except ImportError:
    Image = None


def make_output_filename(prefix):
    """Return a filename with the current date and time."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return prefix + "_" + timestamp + ".txt"


def read_values_from_file(filename):
    """
    Read values separated by spaces, commas, or new lines.
    This supports common formats used in simple class data files.
    """
    with open(filename, "r", encoding="utf-8", errors="replace") as file:
        contents = file.read()

    contents = contents.replace(",", " ").replace(";", " ")
    return contents.split()


class ShellyL_MenuClass:
    """
    Design:
    This class displays a menu and returns a valid numbered choice.

    Thinking steps:
    1. Store the title and list of menu choices.
    2. Display each choice with a number.
    3. Ask for the user's selection.
    4. Repeat until the user enters a valid choice.

    Testing:
    Test valid choices, out-of-range numbers, and non-number input.
    """

    def __init__(self, title, options):
        self.title = title
        self.options = options

    def display(self):
        print("\n" + "=" * 42)
        print(self.title)
        print("=" * 42)

        for number, option in enumerate(self.options, start=1):
            print(str(number) + ". " + option)

        while True:
            answer = input("Enter your choice: ").strip()

            try:
                choice = int(answer)
                if 1 <= choice <= len(self.options):
                    return choice
                print("Please choose a number shown in the menu.")
            except ValueError:
                print("Invalid input. Please enter a number.")


class ShellyL_PortScannerClass:
    """
    Design:
    This class loads IP addresses and port numbers, runs TCP connection
    checks, displays results, and saves them to a timestamped file.

    Thinking steps:
    1. Load IP addresses from IPNums.txt or accept manual input.
    2. Load ports from PortNums.txt or accept manual input.
    3. Validate addresses, ports, and timeout values.
    4. Check each selected IP address and port using a TCP socket.
    5. Display results and save them without overwriting older files.

    Testing:
    Test file loading, manual input, invalid values, timeout settings,
    a permitted test host, and timestamped output.
    """

    def __init__(self):
        self.ip_addresses = []
        self.ports = []
        self.timeout = 1.0
        self.results = []

    def read_ports_file(self):
        try:
            values = read_values_from_file("PortNums.txt")
        except OSError:
            print("Could not open PortNums.txt. Check that it is in this folder.")
            return

        valid_ports = []
        for value in values:
            try:
                port = int(value)
                if 1 <= port <= 65535:
                    valid_ports.append(port)
                else:
                    print("Skipping port outside 1-65535:", value)
            except ValueError:
                print("Skipping invalid port entry:", value)

        self.ports = sorted(set(valid_ports))
        print("Loaded", len(self.ports), "valid port number(s).")
        if not self.ports:
            print("No valid ports were found in PortNums.txt.")

    def enter_ports(self):
        text = input("Enter one or more ports separated by commas or spaces: ")
        valid_ports = []

        for value in text.replace(",", " ").split():
            try:
                port = int(value)
                if 1 <= port <= 65535:
                    valid_ports.append(port)
                else:
                    print("Port must be between 1 and 65535:", value)
            except ValueError:
                print("Not a valid port number:", value)

        if valid_ports:
            self.ports = sorted(set(valid_ports))
            print("Selected ports:", self.ports)
        else:
            print("No valid ports were entered.")

    def read_ips_file(self):
        try:
            values = read_values_from_file("IPNums.txt")
        except OSError:
            print("Could not open IPNums.txt. Check that it is in this folder.")
            return

        valid_ips = []
        for value in values:
            try:
                ipaddress.ip_address(value)
                valid_ips.append(value)
            except ValueError:
                print("Skipping invalid IP address:", value)

        self.ip_addresses = list(dict.fromkeys(valid_ips))
        print("Loaded", len(self.ip_addresses), "valid IP address(es).")
        if not self.ip_addresses:
            print("No valid IP addresses were found in IPNums.txt.")

    def enter_ips(self):
        text = input(
            "Enter one or more IP addresses separated by commas or spaces: "
        )
        valid_ips = []

        for value in text.replace(",", " ").split():
            try:
                ipaddress.ip_address(value)
                valid_ips.append(value)
            except ValueError:
                print("Invalid IP address:", value)

        if valid_ips:
            self.ip_addresses = list(dict.fromkeys(valid_ips))
            print("Selected IP addresses:", self.ip_addresses)
        else:
            print("No valid IP addresses were entered.")

    def set_timeout(self):
        answer = input("Enter timeout in seconds (for example, 1 or 1.5): ")
        try:
            value = float(answer)
            if 0 < value <= 60:
                self.timeout = value
                print("Timeout set to", self.timeout, "seconds.")
            else:
                print("Timeout must be greater than 0 and no more than 60.")
        except ValueError:
            print("Please enter a valid number.")

    def scan_ports(self):
        if not self.ip_addresses:
            print("Load or enter IP addresses before scanning.")
            return
        if not self.ports:
            print("Load or enter ports before scanning.")
            return

        print("\nOnly scan computers and networks you have permission to test.")
        confirm = input("Continue with this scan? (y/n): ").strip().lower()
        if confirm != "y":
            print("Scan cancelled.")
            return

        self.results = []
        for address in self.ip_addresses:
            for port in self.ports:
                try:
                    ip_version = ipaddress.ip_address(address).version
                    family = socket.AF_INET if ip_version == 4 else socket.AF_INET6

                    with socket.socket(family, socket.SOCK_STREAM) as connection:
                        connection.settimeout(self.timeout)
                        status = connection.connect_ex((address, port))

                    if status == 0:
                        status_text = "OPEN"
                    else:
                        status_text = "CLOSED, FILTERED, OR UNREACHABLE"

                    result = address + "," + str(port) + "," + status_text
                except (OSError, ValueError) as error:
                    result = address + "," + str(port) + ",ERROR: " + str(error)

                self.results.append(result)
                print(result.replace(",", " | "))

        output_name = make_output_filename("PortScanResults")
        try:
            with open(output_name, "w", encoding="utf-8") as file:
                file.write("IP Address,Port,Result\n")
                for result in self.results:
                    file.write(result + "\n")
            print("Results saved to", output_name)
        except OSError:
            print("Could not save the scan results.")

    def menu(self):
        menu = ShellyL_MenuClass(
            "PORT SCANNING",
            [
                "Read standard ports from PortNums.txt",
                "Enter port numbers manually",
                "Read IP addresses from IPNums.txt",
                "Enter IP addresses manually",
                "Change socket timeout",
                "Run port scan and save results",
                "Go to Network Tools Menu",
            ],
        )

        while True:
            choice = menu.display()
            if choice == 1:
                self.read_ports_file()
            elif choice == 2:
                self.enter_ports()
            elif choice == 3:
                self.read_ips_file()
            elif choice == 4:
                self.enter_ips()
            elif choice == 5:
                self.set_timeout()
            elif choice == 6:
                self.scan_ports()
            elif choice == 7:
                return


class ShellyL_FileLogScanningClass:
    """
    Design:
    This class searches a chosen log file for several words and saves
    matching lines with their original line numbers.

    Thinking steps:
    1. Ask for the log filename.
    2. Ask for a separator and multiple search words.
    3. Let the user choose ALL words or ANY words.
    4. Search each nonblank log line while keeping original line numbers.
    5. Display and save matching lines to a timestamped file.

    Testing:
    Test ALL and ANY searches, no matches, invalid choices, a missing
    file, blank lines, line numbering, and saving results.
    """

    def __init__(self):
        self.filename = ""
        self.words = []
        self.results = []

    def search_log(self):
        self.filename = input("Enter the log filename: ").strip()
        if not self.filename:
            print("Filename cannot be blank.")
            return

        try:
            with open(
                self.filename, "r", encoding="utf-8", errors="replace"
            ) as file:
                lines = file.readlines()
        except OSError:
            print("Could not open that log file.")
            return

        separator = input(
            "Enter the separator between words (for example, comma): "
        )
        if separator == "":
            print("The separator cannot be blank.")
            return

        word_text = input("Enter the search words using that separator: ")
        self.words = [
            word.strip().lower()
            for word in word_text.split(separator)
            if word.strip()
        ]
        if not self.words:
            print("Enter at least one search word.")
            return

        search_menu = ShellyL_MenuClass(
            "CHOOSE SEARCH TYPE",
            ["Find lines containing ALL words", "Find lines containing ANY words"],
        )
        search_choice = search_menu.display()

        self.results = []
        for line_number, line in enumerate(lines, start=1):
            # Ignore blank lines, but do not change the original line numbers.
            if not line.strip():
                continue

            lower_line = line.lower()
            if search_choice == 1:
                match = all(word in lower_line for word in self.words)
            else:
                match = any(word in lower_line for word in self.words)

            if match:
                self.results.append(str(line_number) + ": " + line.rstrip())

        if self.results:
            print("\n===== SEARCH RESULTS =====")
            for result in self.results:
                print(result)
        else:
            print("No matching lines were found.")

        output_name = make_output_filename("LogSearchResults")
        try:
            with open(output_name, "w", encoding="utf-8") as file:
                for result in self.results:
                    file.write(result + "\n")
            print("Results saved to", output_name)
        except OSError:
            print("Could not save the search results.")

    def menu(self):
        menu = ShellyL_MenuClass(
            "LOG FILE SCANNING",
            ["Search a log file", "Go to Forensics Tools Menu"],
        )

        while True:
            choice = menu.display()
            if choice == 1:
                self.search_log()
            elif choice == 2:
                return




class WebTextParser(HTMLParser):
    """Gets readable text from an HTML page."""

    def __init__(self):
        """Initialize the objects and the data that their methods will use."""
        super().__init__()
        self.text_parts = []
        self.skip_tag = None

    def handle_starttag(self, tag, attrs):
        """Remember when script or style content begins so it is not added to readable page text."""
        if tag in ("script", "style"):
            self.skip_tag = tag

    def handle_endtag(self, tag):
        """Stop skipping text when the matching script or style element ends."""
        if tag == self.skip_tag:
            self.skip_tag = None

    def handle_data(self, data):
        """Collect visible page text while ignoring script and style contents."""
        if self.skip_tag is None:
            self.text_parts.append(data)

    def get_text(self):
        """Return all collected page text as one string."""
        return " ".join(self.text_parts)


class ShellyL_GetSearchWeb:
    """Downloads web pages and searches their words."""

    def __init__(self):
        # These are the same default and custom sources used in Lab 10.
        """Initialize the objects and the data that their methods will use."""
        self.SourcesDnary = {
            "Python": "https://www.python.org/",
            "NIST": "https://www.nist.gov/"
        }

        self.Custom1List = [
            ("NASA", "https://www.nasa.gov/"),
            ("NOAA", "https://www.noaa.gov/"),
            ("National Archives", "https://www.archives.gov/")
        ]

        self.Custom2List = [
            ("CISA", "https://www.cisa.gov/"),
            ("FBI", "https://www.fbi.gov/"),
            ("USA.gov", "https://www.usa.gov/")
        ]

        Custom1 = random.choice(self.Custom1List)
        Custom2 = random.choice(self.Custom2List)

        self.SourcesDnary[Custom1[0]] = Custom1[1]
        self.SourcesDnary[Custom2[0]] = Custom2[1]

        # Start with the four Lab 10 sources.
        self.urls = list(self.SourcesDnary.items())
        self.search_words = []
        self.results = []

    def ask_for_urls(self):
        """Ask for a source name and its URL."""
        self.urls = []

        while True:
            source = input("Enter the website source name: ").strip()
            url = input("Enter the website URL: ").strip()

            if source and url:
                self.urls.append((source, url))
            else:
                print("Both the source and URL are required.")

            again = input("Would you like to enter another URL? (y/n): ")
            if again.lower() != "y":
                break

    def read_urls_from_file(self):
        """Read source and URL pairs from a file."""
        filename = input("Enter the URL file name: ").strip()

        try:
            loaded_urls = []

            with open(filename, "r", encoding="utf-8") as file:
                reader = csv.reader(file)

                for row in reader:
                    if len(row) >= 2:
                        source = row[0].strip()
                        url = row[1].strip()

                        # Ignore a heading row, if the file has one.
                        if source.lower() == "source":
                            continue

                        if source and url:
                            loaded_urls.append((source, url))

            self.urls = loaded_urls
            print("URLs successfully loaded:", len(self.urls))

            if not self.urls:
                print("No valid source and URL pairs were found.")

        except FileNotFoundError:
            print("File was not found. Check the file name and try again.")
        except Exception as error:
            print("Error reading URL file:", error)

    def ask_for_search_words(self):
        """Ask for up to 10 comma-separated search words."""
        answer = input(
            "Enter up to 10 search words separated by commas: "
        )

        self.search_words = []

        for word in answer.split(","):
            clean_word = ""

            # This follows Lab 10 by keeping alphabetic characters only.
            for letter in word.strip().lower():
                if "a" <= letter <= "z":
                    clean_word += letter

            if clean_word and clean_word not in self.search_words:
                self.search_words.append(clean_word)

            if len(self.search_words) == 10:
                break

        print("Search words:", self.search_words)

    def get_web_page(self, source, url):
        """Download a web page and return its readable text."""
        try:
            if not url.startswith(("http://", "https://")):
                url = "https://" + url

            request = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0"}
            )

            with urllib.request.urlopen(request, timeout=20) as response:
                html = response.read().decode("utf-8", errors="ignore")

            parser = WebTextParser()
            parser.feed(html)
            return parser.get_text()

        except Exception as error:
            print("Could not open website:", source)
            print(error)
            return None

    def make_word_lists(self, page_text):
        """
        Use the Lab 10 method: find non-alphabetic characters,
        build a word list, remove duplicates, and sort the words.
        """
        lower_text = page_text.lower()
        lines = lower_text.splitlines()

        non_alpha_list = []

        for line in lines:
            for character in line:
                if character < "a" or character > "z":
                    if character.isprintable():
                        if character not in non_alpha_list:
                            non_alpha_list.append(character)

        alpha_words_list = []

        for line in lines:
            word = ""

            for character in line:
                if character in non_alpha_list:
                    if word != "":
                        alpha_words_list.append(word)
                        word = ""
                else:
                    word += character

            if word != "":
                alpha_words_list.append(word)

        unique_words = []

        for word in alpha_words_list:
            if word not in unique_words:
                unique_words.append(word)

        unique_words.sort()

        return non_alpha_list, alpha_words_list, unique_words

    def run_search(self):
        """Download each page and count the requested words."""
        self.results = []

        if not self.urls:
            print("Please enter URLs or read URLs from a file first.")
            return

        if not self.search_words:
            print("Please enter search words first.")
            return

        for source, url in self.urls:
            print("\nProcessing:", source)
            page_text = self.get_web_page(source, url)

            if page_text is None:
                continue

            non_alpha, all_words, unique_words = self.make_word_lists(
                page_text
            )

            word_counts = {}

            for word in self.search_words:
                # Count complete words, like Lab 10, not partial matches.
                word_counts[word] = all_words.count(word)

            self.results.append({
                "source": source,
                "url": url,
                "non_alpha": non_alpha,
                "unique_count": len(unique_words),
                "unique_words": unique_words,
                "word_counts": word_counts
            })

            print("Finished:", source)

        print("\nWebsite search completed.")

    def create_report(self):
        """Create an aligned table and detailed website results."""
        lines = []
        lines.append("WEBSITE WORD SEARCH RESULTS")
        lines.append("-" * 100)

        if not self.results:
            lines.append("No results are available.")
            return "\n".join(lines)

        header = f"{'Source':<22}{'Unique Words':>15}"
        for word in self.search_words:
            header += f"{word[:12]:>15}"
        lines.append(header)
        lines.append("-" * 100)

        for result in self.results:
            row = (
                f"{result['source'][:21]:<22}"
                f"{result['unique_count']:>15}"
            )

            for word in self.search_words:
                row += f"{result['word_counts'].get(word, 0):>15}"

            lines.append(row)

        lines.append("\nWEBSITE LINKS")
        for result in self.results:
            lines.append(
                result["source"] + ": " + result["url"]
            )

        lines.append("\nUNIQUE ALPHABETIC WORDS")
        for result in self.results:
            lines.append("\nWebsite: " + result["source"])
            lines.append(
                "Number of unique words: "
                + str(result["unique_count"])
            )
            lines.append(", ".join(result["unique_words"]))

        return "\n".join(lines)

    def display_results(self):
        """Display the tabulated results on the screen."""
        print(self.create_report())

    def save_results(self):
        """Save the tabulated results to a text file."""
        if not self.results:
            print("Run a website search before saving results.")
            return

        filename = input("Enter a name for the results file: ").strip()

        if not filename:
            print("A file name is required.")
            return

        try:
            if __import__("os").path.exists(filename):
                replace_file = input(
                    "This file already exists. Replace it? (y/n): "
                ).strip().lower()
                if replace_file != "y":
                    print("File was not changed.")
                    return

            with open(filename, "w", encoding="utf-8") as file:
                file.write(self.create_report())

            print("Results successfully saved to", filename)

        except Exception as error:
            print("Could not save results:", error)


class ShellyL_Vulnerabilities:
    """Downloads and searches the CISA known exploited vulnerabilities."""

    def __init__(self):
        """Initialize the objects and the data that their methods will use."""
        self.vulnerabilities = []
        self.json_url = (
            "https://www.cisa.gov/sites/default/files/feeds/"
            "known_exploited_vulnerabilities.json"
        )

    def get_vulnerabilities(self):
        """Download the CISA JSON feed and store its vulnerability list."""
        try:
            request = urllib.request.Request(
                self.json_url,
                headers={"User-Agent": "Mozilla/5.0"}
            )

            with urllib.request.urlopen(request, timeout=30) as response:
                data = json.loads(response.read().decode("utf-8"))

            self.vulnerabilities = data.get("vulnerabilities", [])

            output_name = "CISA_Vulnerabilities.json"
            if Path(output_name).exists():
                replace_file = input(
                    output_name + " already exists. Replace it? (y/n): "
                ).strip().lower()
                if replace_file != "y":
                    print("Existing CISA file was not changed.")
                    return True

            with open(output_name, "w", encoding="utf-8") as file:
                json.dump(data, file, indent=4)

            print("\nCISA vulnerability data obtained successfully.")
            print(
                "Number of vulnerabilities:",
                len(self.vulnerabilities)
            )
            return True

        except Exception as error:
            print("Could not get CISA data:", error)
            return False

    def search_vulnerabilities_by_year(self):
        """Search descriptions without case sensitivity and group by year."""
        if not self.vulnerabilities:
            print("Please download the CISA data first.")
            return

        phrase = input(
            "\nEnter one search word or phrase: "
        ).strip().lower()

        if not phrase:
            print("Please enter a search word or phrase.")
            return

        yearly_results = {}

        for vulnerability in self.vulnerabilities:
            description = vulnerability.get("shortDescription", "")

            if phrase in description.lower():
                date_added = vulnerability.get("dateAdded", "")
                cve_id = vulnerability.get("cveID", "Unknown")

                if len(date_added) >= 4:
                    year = date_added[:4]

                    if year not in yearly_results:
                        yearly_results[year] = []

                    yearly_results[year].append(cve_id)

        print("\n========== CISA Search Results ==========")
        print("Search phrase:", phrase)
        print(f"\n{'Year':<12}{'Number Found':<18}CVE IDs")
        print("-" * 75)

        if not yearly_results:
            print("No matching vulnerabilities were found.")
            return

        for year in sorted(yearly_results):
            cve_ids = ", ".join(yearly_results[year])
            print(
                f"{year:<12}{len(yearly_results[year]):<18}{cve_ids}"
            )

        print("\nSearch completed.")



class ShellyL_XMLFeedClass:
    """Reads XML feeds, searches them, displays matches, and saves results."""

    def __init__(self):
        """Initialize the objects and the data that their methods will use."""
        self.feed_urls = []
        self.feed_data = []
        self.search_words = []
        self.search_results = []

    def read_feed_urls(self):
        """Read one XML feed URL from each line of a text file."""
        filename = input("Enter the XML URL file name: ").strip()

        if not filename:
            print("A file name is required.")
            return

        try:
            urls = []
            with open(filename, "r", encoding="utf-8") as file:
                for line in file:
                    url = line.strip()
                    if url and not url.startswith("#"):
                        urls.append(url)

            if len(urls) < 5:
                print("The file must contain at least 5 XML feed URLs.")
                return

            self.feed_urls = urls
            self.feed_data = []
            self.search_results = []
            print("XML feed URLs loaded:", len(self.feed_urls))

        except FileNotFoundError:
            print("File was not found. Check the name and try again.")
        except Exception as error:
            print("Could not read the URL file:", error)

    def get_tag_text(self, element, names):
        """Find text in an XML tag, including namespaced tags."""
        for child in element.iter():
            tag_name = child.tag.split("}")[-1].lower()
            if tag_name in names and child.text:
                return child.text.strip()
        return ""

    def get_entry_links(self, entry):
        """Get every web link from one feed entry."""
        links = []
        for child in entry.iter():
            if child.tag.split("}")[-1].lower() == "link":
                link = child.attrib.get("href", "").strip()
                if not link and child.text:
                    link = child.text.strip()
                if link and link not in links:
                    links.append(link)
        return links

    def get_feed_from_url(self, url):
        """Download one XML feed and turn its entries into dictionaries."""
        request = urllib.request.Request(
            url, headers={"User-Agent": "Mozilla/5.0"}
        )
        with urllib.request.urlopen(request, timeout=25) as response:
            xml_text = response.read()

        root = ET.fromstring(xml_text)
        feed_name = self.get_tag_text(root, {"title"})
        if not feed_name:
            feed_name = url

        entries = []
        for element in root.iter():
            tag_name = element.tag.split("}")[-1].lower()
            if tag_name in {"item", "entry"}:
                title = self.get_tag_text(element, {"title"})
                pub_date = self.get_tag_text(
                    element, {"pubdate", "published", "updated", "date"}
                )
                description_parts = []
                for child in element.iter():
                    child_name = child.tag.split("}")[-1].lower()
                    if child_name in {"description", "summary", "content", "encoded"}:
                        if child.text:
                            description_parts.append(child.text.strip())
                entries.append({
                    "title": title or "No title",
                    "publication_date": pub_date or "Unknown",
                    "links": self.get_entry_links(element),
                    "description": " ".join(description_parts)
                })

        return {"feed_name": feed_name, "feed_url": url, "entries": entries}

    def get_xml_feed_data(self):
        """Download each URL and store its feed name and entries."""
        if not self.feed_urls:
            print("Read an XML URL file first.")
            return

        self.feed_data = []
        for url in self.feed_urls:
            print("\nDownloading XML feed:", url)
            try:
                feed = self.get_feed_from_url(url)
                self.feed_data.append(feed)
                print("Loaded:", feed["feed_name"])
                print("Entries:", len(feed["entries"]))
            except Exception as error:
                print("Could not read this XML feed:", error)

        print("\nXML feed download finished.")
        print("Feeds loaded:", len(self.feed_data))

    def search_feeds_for_text(self):
        """Find entries that contain one or more of up to 10 search words."""
        if not self.feed_data:
            print("Get the XML feed data first.")
            return

        answer = input(
            "Enter up to 10 words or phrases separated by commas: "
        ).strip()
        words = []
        for part in answer.split(","):
            word = part.strip()
            if word and word.lower() not in [item.lower() for item in words]:
                words.append(word)
            if len(words) == 10:
                break

        if not words:
            print("Enter at least one search word or phrase.")
            return

        self.search_words = words
        self.search_results = []

        for feed in self.feed_data:
            for entry in feed["entries"]:
                searchable_text = (
                    feed["feed_name"] + " " + entry["title"] + " "
                    + entry["publication_date"] + " "
                    + entry["description"] + " "
                    + " ".join(entry["links"])
                ).lower()

                found_words = []
                for word in self.search_words:
                    if word.lower() in searchable_text:
                        found_words.append(word)

                if found_words:
                    links = entry["links"] if entry["links"] else ["No link"]
                    for link in links:
                        self.search_results.append({
                            "feed_name": feed["feed_name"],
                            "words_found": found_words,
                            "publication_date": entry["publication_date"],
                            "title": entry["title"],
                            "link": link
                        })

        print("Search completed.")
        print("Matching feed entries:", len(self.search_results))

    def display_feed_search_data(self):
        """Display all matches in a numbered table."""
        if not self.search_results:
            print("No search results are available.")
            return

        print("\nXML FEED SEARCH RESULTS")
        print("-" * 125)
        print(
            f"{'No.':<6}{'Feed Name':<24}{'Words Found':<22}"
            f"{'Publication Date':<22}{'Feed Title':<28}Web Link"
        )
        print("-" * 125)

        for number, result in enumerate(self.search_results, start=1):
            print(
                f"{number:<6}{result['feed_name'][:23]:<24}"
                f"{', '.join(result['words_found'])[:21]:<22}"
                f"{result['publication_date'][:21]:<22}"
                f"{result['title'][:27]:<28}{result['link']}"
            )

    def save_feed_search_data(self):
        """Save matching feed data as JSON with four spaces of indentation."""
        if not self.search_results:
            print("Run a feed search before saving.")
            return

        filename = input("Enter a name for the JSON file: ").strip()
        if not filename:
            print("A file name is required.")
            return
        if not filename.lower().endswith(".json"):
            filename += ".json"

        try:
            file_path = filename
            if __import__("os").path.exists(file_path):
                answer = input(
                    "This file already exists. Replace it? (y/n): "
                ).strip().lower()
                if answer != "y":
                    print("File was not changed.")
                    return

            with open(file_path, "w", encoding="utf-8") as file:
                json.dump(self.search_results, file, indent=4)

            print("Search data saved to:", file_path)
        except Exception as error:
            print("Could not save the JSON file:", error)





class ShellyL_SystemInformationClass:
    """
    Shows useful information about the computer.
    It uses psutil to read CPU, memory, disk, and network information.
    """

    def show_system_information(self):
        """Display at least six system details. No parameters are needed."""
        print("\\n========== SYSTEM INFORMATION ==========")
        print("Computer name:", platform.node())
        print("Operating system:", platform.system(), platform.release())
        print("Processor:", platform.processor())
        print("Python version:", platform.python_version())

        if psutil is None:
            print("The psutil library is not installed.")
            print("Install it with: pip install psutil")
            return

        print("CPU cores:", psutil.cpu_count())
        print("CPU use:", psutil.cpu_percent(interval=1), "%")

        memory = psutil.virtual_memory()
        print("Total memory:", round(memory.total / (1024 ** 3), 2), "GB")
        print("Memory use:", memory.percent, "%")

        disk = psutil.disk_usage(os.getcwd())
        print("Disk space total:", round(disk.total / (1024 ** 3), 2), "GB")
        print("Disk space used:", disk.percent, "%")

        network = psutil.net_io_counters()
        print("Bytes sent:", network.bytes_sent)
        print("Bytes received:", network.bytes_recv)


class ShellyL_APIDataClass:
    """
    Gets cybersecurity information from the public NIST NVD API.
    The user enters a search word, and the program saves the results
    in JSON, CSV, and TXT formats.
    """

    def __init__(self):
        """Set up the API address and an empty list for the results."""
        self.api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.results = []

    def get_api_data(self):
        """Ask for a keyword, request matching CVEs, and store the results."""
        keyword = input("Enter a cybersecurity search word: ").strip()
        if not keyword:
            print("Please enter a search word.")
            return

        query = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": 10})
        url = self.api_url + "?" + query
        request = urllib.request.Request(
            url, headers={"User-Agent": "ShellyLA02 Student Program"}
        )

        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                data = json.loads(response.read().decode("utf-8"))

            self.results = []
            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                descriptions = cve.get("descriptions", [])
                description = ""
                if descriptions:
                    description = descriptions[0].get("value", "")

                self.results.append({
                    "id": cve.get("id", "Unknown"),
                    "published": cve.get("published", "Unknown"),
                    "description": description
                })

            print("API search completed.")
            print("Matching records:", len(self.results))
            self.display_sample_data()

        except Exception as error:
            print("Could not get API data:", error)

    def display_sample_data(self):
        """Display a short sample of the downloaded API records."""
        if not self.results:
            print("There is no API data to display.")
            return

        print("\\n========== API DATA SAMPLE ==========")
        for item in self.results[:5]:
            print("CVE:", item["id"])
            print("Published:", item["published"])
            print("Description:", item["description"][:180])
            print("-" * 50)

    def save_api_data(self):
        """Save the API results as JSON, CSV, and TXT files."""
        if not self.results:
            print("Get API data before saving.")
            return

        try:
            with open("APIResults.json", "w", encoding="utf-8") as file:
                json.dump(self.results, file, indent=4)

            with open("APIResults.csv", "w", newline="", encoding="utf-8") as file:
                writer = csv.DictWriter(
                    file, fieldnames=["id", "published", "description"]
                )
                writer.writeheader()
                writer.writerows(self.results)

            with open("APIResults.txt", "w", encoding="utf-8") as file:
                for item in self.results:
                    file.write("CVE: " + item["id"] + "\\n")
                    file.write("Published: " + item["published"] + "\\n")
                    file.write("Description: " + item["description"] + "\\n")
                    file.write("-" * 50 + "\\n")

            print("Saved APIResults.json")
            print("Saved APIResults.csv")
            print("Saved APIResults.txt")

        except OSError as error:
            print("Could not save API files:", error)

    def read_saved_api_data(self):
        """Read the JSON results file and show a short sample."""
        try:
            with open("APIResults.json", "r", encoding="utf-8") as file:
                saved_data = json.load(file)

            print("\\nSaved API records:", len(saved_data))
            for item in saved_data[:3]:
                print(item["id"], "-", item["description"][:120])

        except FileNotFoundError:
            print("APIResults.json was not found. Save API data first.")
        except Exception as error:
            print("Could not read the API file:", error)


class ShellyL_ImageMetaDataClass:
    """
    Reads and edits image metadata using the exif package.
    The program displays and can change three fields:
    image description, artist, and copyright.
    """

    def __init__(self):
        """Start with no selected image."""
        self.filename = ""
        self.image = None

    def open_image_file(self):
        """Ask for an image filename and read its EXIF information."""
        if Image is None:
            print("The exif library is not installed.")
            print("Install it with: pip install exif")
            return

        self.filename = input("Enter the image filename: ").strip()
        if not self.filename:
            print("A filename is required.")
            return

        try:
            with open(self.filename, "rb") as file:
                self.image = Image(file)

            if not self.image.has_exif:
                print("This image does not contain EXIF metadata.")
                self.image = None
                return

            print("Image metadata loaded.")
            self.display_metadata()

        except FileNotFoundError:
            print("Image file was not found.")
        except Exception as error:
            print("Could not open image metadata:", error)

    def display_metadata(self):
        """Display the three metadata fields used by this assignment."""
        if self.image is None:
            print("Open an image first.")
            return

        print("\\n========== IMAGE METADATA ==========")
        print("Image description:", getattr(self.image, "image_description", "Not set"))
        print("Artist:", getattr(self.image, "artist", "Not set"))
        print("Copyright:", getattr(self.image, "copyright", "Not set"))

    def change_metadata(self):
        """Ask the user for new values for three metadata fields."""
        if self.image is None:
            print("Open an image first.")
            return

        description = input("Enter a new image description: ").strip()
        artist = input("Enter a new artist name: ").strip()
        copyright_text = input("Enter new copyright information: ").strip()

        if description:
            self.image.image_description = description
        if artist:
            self.image.artist = artist
        if copyright_text:
            self.image.copyright = copyright_text

        print("Metadata values updated in memory.")
        self.display_metadata()

    def save_edited_image(self):
        """Save the changed metadata to a new image file."""
        if self.image is None or not self.filename:
            print("Open an image first.")
            return

        output_name = "edited_" + os.path.basename(self.filename)
        try:
            with open(output_name, "wb") as file:
                file.write(self.image.get_file())
            print("Edited image saved as:", output_name)
        except Exception as error:
            print("Could not save edited image:", error)


class ShellyL_Menu:
    """Shows the main menu and controls the program's submenus."""

    def show_main_menu(self):
        """Display the main menu and return the user's choice."""
        print("\\n========== MAIN MENU ==========")
        print("1. Network Menu")
        print("2. Forensics Menu")
        print("3. Get Web Data Menu")
        print("4. Quit")
        return input("Enter choice 1-4: ").strip()

    def network_menu(self, port_scanner):
        """Open the Assignment 1 port scanning tools."""
        port_scanner.menu()

    def forensics_menu(self, log_scanner, system_tools, image_tools):
        """Show log scanning, system information, and image metadata tools."""
        while True:
            print("\\n========== FORENSICS MENU ==========")
            print("1. Log File Scanning")
            print("2. System Information")
            print("3. Image Metadata")
            print("4. Go Back")
            choice = input("Enter choice 1-4: ").strip()

            if choice == "1":
                log_scanner.menu()
            elif choice == "2":
                system_tools.show_system_information()
            elif choice == "3":
                self.image_menu(image_tools)
            elif choice == "4":
                break
            else:
                print("Invalid choice. Try again.")

    def image_menu(self, image_tools):
        """Control the image metadata choices."""
        while True:
            print("\\n========== IMAGE METADATA MENU ==========")
            print("1. Open Image and View Metadata")
            print("2. Change Three Metadata Fields")
            print("3. Save Edited Image")
            print("4. Go Back")
            choice = input("Enter choice 1-4: ").strip()

            if choice == "1":
                image_tools.open_image_file()
            elif choice == "2":
                image_tools.change_metadata()
            elif choice == "3":
                image_tools.save_edited_image()
            elif choice == "4":
                break
            else:
                print("Invalid choice. Try again.")

    def api_menu(self, api_tools):
        """Control the API data choices."""
        while True:
            print("\\n========== API DATA MENU ==========")
            print("1. Get Cybersecurity API Data")
            print("2. Save JSON, CSV, and TXT Files")
            print("3. Read Saved API Data")
            print("4. Go Back")
            choice = input("Enter choice 1-4: ").strip()

            if choice == "1":
                api_tools.get_api_data()
            elif choice == "2":
                api_tools.save_api_data()
            elif choice == "3":
                api_tools.read_saved_api_data()
            elif choice == "4":
                break
            else:
                print("Invalid choice. Try again.")

    def web_data_menu(self, web, vulnerabilities, xml_feeds, api_tools):
        """Control the HTML, CISA, XML, and API tools."""
        while True:
            print("\\n========== GET WEB DATA MENU ==========")
            print("1. Get Web HTML Pages")
            print("2. Check Vulnerabilities Data")
            print("3. Get Web XML Pages")
            print("4. Get API Data")
            print("5. Go Back")
            choice = input("Enter choice 1-5: ").strip()

            if choice == "1":
                self.html_menu(web)
            elif choice == "2":
                self.vulnerability_menu(vulnerabilities)
            elif choice == "3":
                self.xml_menu(xml_feeds)
            elif choice == "4":
                self.api_menu(api_tools)
            elif choice == "5":
                break
            else:
                print("Invalid choice. Try again.")

    def html_menu(self, web):
        """Control all choices in the HTML submenu."""
        while True:
            print("\\n========== WEB HTML MENU ==========")
            print("1. Ask for URLs")
            print("2. Read URLs From File")
            print("3. Enter Search Words")
            print("4. Run Search")
            print("5. Display Results")
            print("6. Save Results")
            print("7. Go Back")
            choice = input("Enter choice 1-7: ").strip()

            if choice == "1":
                web.ask_for_urls()
            elif choice == "2":
                web.read_urls_from_file()
            elif choice == "3":
                web.ask_for_search_words()
            elif choice == "4":
                web.run_search()
            elif choice == "5":
                web.display_results()
            elif choice == "6":
                web.save_results()
            elif choice == "7":
                break
            else:
                print("Invalid choice. Try again.")

    def vulnerability_menu(self, vulnerabilities):
        """Download CISA data and show the vulnerability search menu."""
        if not vulnerabilities.get_vulnerabilities():
            return

        while True:
            print("\\n========== CISA VULNERABILITY MENU ==========")
            print("1. Search Vulnerabilities by Year")
            print("2. Go Back")
            choice = input("Enter choice 1-2: ").strip()

            if choice == "1":
                vulnerabilities.search_vulnerabilities_by_year()
            elif choice == "2":
                break
            else:
                print("Invalid choice. Try again.")

    def xml_menu(self, xml_feeds):
        """Control the XML feed choices."""
        while True:
            print("\\n========== XML FEED MENU ==========")
            print("1. Read XML Feed URLs File")
            print("2. Get XML Feeds Data")
            print("3. Search Feeds Data")
            print("4. Display Search Results")
            print("5. Save Search Results to JSON")
            print("6. Go Back")
            choice = input("Enter choice 1-6: ").strip()

            if choice == "1":
                xml_feeds.read_feed_urls()
            elif choice == "2":
                xml_feeds.get_xml_feed_data()
            elif choice == "3":
                xml_feeds.search_feeds_for_text()
            elif choice == "4":
                xml_feeds.display_feed_search_data()
            elif choice == "5":
                xml_feeds.save_feed_search_data()
            elif choice == "6":
                break
            else:
                print("Invalid choice. Try again.")

    def main_menu(self, port_scanner, log_scanner, web, vulnerabilities,
                  xml_feeds, system_tools, api_tools, image_tools):
        """Keep the main menu running until the user chooses to quit."""
        while True:
            choice = self.show_main_menu()

            if choice == "1":
                self.network_menu(port_scanner)
            elif choice == "2":
                self.forensics_menu(log_scanner, system_tools, image_tools)
            elif choice == "3":
                self.web_data_menu(web, vulnerabilities, xml_feeds, api_tools)
            elif choice == "4":
                print("Thank you for using the program!")
                break
            else:
                print("Invalid choice. Enter 1, 2, 3, or 4.")


def main():
    """Create each tool object and start the main menu."""
    port_scanner = ShellyL_PortScannerClass()
    log_scanner = ShellyL_FileLogScanningClass()
    web = ShellyL_GetSearchWeb()
    vulnerabilities = ShellyL_Vulnerabilities()
    xml_feeds = ShellyL_XMLFeedClass()
    system_tools = ShellyL_SystemInformationClass()
    api_tools = ShellyL_APIDataClass()
    image_tools = ShellyL_ImageMetaDataClass()
    menu = ShellyL_Menu()

    menu.main_menu(
        port_scanner, log_scanner, web, vulnerabilities, xml_feeds,
        system_tools, api_tools, image_tools
    )


if __name__ == "__main__":
    main()
