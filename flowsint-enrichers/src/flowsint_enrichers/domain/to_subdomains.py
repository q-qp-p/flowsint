from typing import Any, Dict, List, Optional, Tuple

import requests
from tools.network.subfinder import SubfinderTool

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_core.utils import is_valid_domain
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain


@flowsint_enricher
class SubdomainEnricher(Enricher):
    """Enricher to find subdomains associated with a domain."""

    # Define types as class attributes - base class handles schema generation automatically
    InputType = Domain
    OutputType = Domain

    @classmethod
    def name(cls) -> str:
        return "domain_to_subdomains"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    async def scan(self, data: List[InputType]) -> List[Dict[str, Any]]:
        """Find subdomains using subfinder (Docker) or fallback to crt.sh."""
        domains: List[Dict[str, Any]] = []
        failures: List[str] = []

        for md in data:
            d = Domain(domain=md.domain)
            # Try subfinder first (Docker-based)
            subdomains, subfinder_error = self.__get_subdomains_from_subfinder(d.domain)

            # If subfinder fails or returns no results, fallback to crt.sh
            if not subdomains:
                reason = (
                    f"subfinder failed for {d.domain} ({subfinder_error})"
                    if subfinder_error
                    else f"subfinder found nothing for {d.domain}"
                )
                Logger.warn(
                    self.sketch_id,
                    {"message": f"{reason}, falling back to crt.sh"},
                )
                try:
                    subdomains = self.__get_subdomains_from_crtsh(d.domain)
                except Exception as e:
                    if subfinder_error is None:
                        # subfinder did run and found nothing: that is a real,
                        # empty answer, so crt.sh failing is not fatal here.
                        Logger.warn(
                            self.sketch_id,
                            {"message": f"crt.sh failed for {d.domain}: {e}"},
                        )
                    else:
                        # Neither source could be queried, so an empty result
                        # would be a lie: report it and count it (#229).
                        Logger.error(
                            self.sketch_id,
                            {
                                "message": f"No subdomain source worked for {d.domain}: "
                                f"subfinder: {subfinder_error}; crt.sh: {e}"
                            },
                        )
                        failures.append(
                            f"{d.domain}: subfinder: {subfinder_error}; crt.sh: {e}"
                        )
                        continue

            domains.append({"domain": d.domain, "subdomains": sorted(subdomains)})

        # Keep partial results when only some domains failed, but if no source
        # could be queried for any input, the scan must not look like an empty
        # success.
        if data and len(failures) == len(data):
            raise RuntimeError(
                f"Subdomain lookup failed for every domain: {'; '.join(failures)}"
            )

        return domains

    def __get_subdomains_from_crtsh(self, domain: str) -> set[str]:
        """Query crt.sh. Raises if crt.sh cannot be queried or answers badly."""
        subdomains: set[str] = set()
        response = requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json", timeout=60
        )
        response.raise_for_status()
        entries = response.json()
        for entry in entries:
            name_value = entry.get("name_value", "")
            for sub in name_value.split("\n"):
                sub = sub.strip().lower()
                if (
                    "*" not in sub
                    and is_valid_domain(sub)
                    and sub.endswith(domain)
                    and sub != domain
                ):
                    subdomains.add(sub)
        return subdomains

    def __get_subdomains_from_subfinder(
        self, domain: str
    ) -> Tuple[set[str], Optional[str]]:
        """Run subfinder. Returns the subdomains and the error, if it failed."""
        try:
            subfinder = SubfinderTool()
            return set(subfinder.launch(domain)), None
        except Exception as e:
            return set(), str(e)

    def postprocess(
        self, results: List[Dict[str, Any]], original_input: List[InputType]
    ) -> List[OutputType]:
        output: List[OutputType] = []
        for domain_obj in results:
            if not self._graph_service:
                continue
            for subdomain in domain_obj["subdomains"]:
                output.append(Domain(domain=subdomain))
                Logger.info(
                    self.sketch_id,
                    {"message": f"{domain_obj['domain']} -> {subdomain}"},
                )

                # Create subdomain node
                parent_domain_obj = Domain(domain=domain_obj["domain"])
                subdomain_obj = Domain(domain=subdomain)
                self.create_node(subdomain_obj)

                # Create relationship from parent domain to subdomain
                self.create_relationship(
                    parent_domain_obj, subdomain_obj, "HAS_SUBDOMAIN"
                )

            self.log_graph_message(
                f"{domain_obj['domain']} -> {len(domain_obj['subdomains'])} subdomain(s) found."
            )

        return output


InputType = SubdomainEnricher.InputType
OutputType = SubdomainEnricher.OutputType
