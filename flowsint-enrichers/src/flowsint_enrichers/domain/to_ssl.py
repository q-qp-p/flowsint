from typing import List, Optional

from tools.network.httpx import HttpxTool

from flowsint_core.core.enricher_base import Enricher
from flowsint_core.core.logger import Logger
from flowsint_enrichers.registry import flowsint_enricher
from flowsint_types.domain import Domain
from flowsint_types.website import Website


@flowsint_enricher
class DomainToTLS(Enricher):
    """[httpX] Get TLS information from a domain."""

    # Define types as class attributes - base class handles schema generation automatically
    InputType = Domain
    OutputType = Website

    # @classmethod
    # def required_params(cls) -> bool:
    #     return True

    @classmethod
    def name(cls) -> str:
        return "domain_to_tls"

    @classmethod
    def category(cls) -> str:
        return "Domain"

    @classmethod
    def key(cls) -> str:
        return "domain"

    async def scan(self, data: List[InputType]) -> List[OutputType]:
        results: List[OutputType] = []

        Logger.info(self.sketch_id, f"(DomainToTLS) Received {len(data)} inputs")

        # An httpx that can't start (e.g. the Docker daemon is unreachable)
        # means nothing was queried. Raise instead of returning [] so the scan
        # ends FAILED rather than COMPLETED with no results (#229).
        try:
            tool = HttpxTool()
        except Exception as e:
            raise RuntimeError(f"(DomainToTLS) Failed to initialize httpx: {e}") from e

        failures: List[str] = []
        for domain in data:
            try:
                httpx_results = tool.launch(target=domain.domain, args=["-tls-probe"])

                if not httpx_results:
                    Logger.error(
                        None,
                        {
                            "message": f"(DomainToTLS) No results for the domain '{domain.domain}'"
                        },
                    )
                    continue
                else:
                    for r_line in httpx_results:
                        web_url = r_line.get("url")
                        web_title = r_line.get("title")
                        web_content_type = r_line.get("content_type")
                        web_statuscode = r_line.get("status_code")  # status_code is int

                        results.append(
                            Website(
                                url=web_url if web_url else None,
                                domain=domain,
                                active=True,
                                title=web_title if web_title else None,
                                content_type=(
                                    web_content_type if web_content_type else None
                                ),
                                status_code=web_statuscode if web_statuscode else None,
                            )
                        )
            except Exception as e:
                Logger.error(
                    self.sketch_id,
                    {
                        "message": f"(DomainToTLS) Exception while querying the domain '{domain.domain}': {e}"
                    },
                )
                failures.append(f"{domain.domain}: {e}")

        # Keep partial results when only some domains failed, but if httpx
        # failed for every input the scan must not look like an empty success.
        if data and len(failures) == len(data):
            raise RuntimeError(
                f"(DomainToTLS) httpx failed for every domain: {'; '.join(failures)}"
            )

        return results

    def postprocess(
        self, results: List[OutputType], input_data: Optional[List[InputType]] = None
    ) -> List[OutputType]:
        if not self._graph_service:
            return results

        if input_data and self._graph_service:
            for domain in input_data:
                for website in results:
                    self.create_node(domain)
                    self.create_node(website)

                    # Create relationship
                    self.create_relationship(domain, website, "TLS_INFO")
                    self.log_graph_message(
                        f"(DomainToTLS) Successfully fetched TLS information for the domain '{domain.domain}'. "
                    )

        return results


# Make types available at module level for easy access
InputType = DomainToTLS.InputType
OutputType = DomainToTLS.OutputType
