import os
import json
import time
import requests
from typing import List, Dict, Optional
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from datetime import datetime

# Target domain
TARGET_DOMAIN = "** YOUR DESIRABLE DOMAIN e.g. *test.com **"

# Search queries
SEARCH_QUERIES = [
    f'slot site:{TARGET_DOMAIN}',
]

# API Keys
SERP_API_KEY = "** TO BE FILLED WITH API KEY FROM SERPAPI **"
OPENROUTER_API_KEY = "** TO BE FILLED WITTH API KEY FROM OPENROUTER"

# LLM Configuration
LLM_MODEL = "anthropic/claude-4.5-sonnet"  # or "openai/gpt-4o"
BATCH_SIZE = 20  # Number of results to send to LLM per batch

# Rate limiting
RATE_LIMIT_SEARCH = 2
RATE_LIMIT_SCRAPE = 1
RATE_LIMIT_LLM = 1

# Maximum results
MAX_RESULTS_PER_QUERY = 100

def search_serpapi(query: str, max_results: int = 10) -> List[Dict]:
    """Search using SerpAPI"""
    if not SERP_API_KEY:
        raise ValueError("SERP_API_KEY not set. Get one at serpapi.com")
    
    url = "https://serpapi.com/search"
    params = {
        "q": query,
        "api_key": SERP_API_KEY,
        "num": max_results,
        "hl": "th",
    }
    
    try:
        response = requests.get(url, params=params, timeout=30)
        response.raise_for_status()
        data = response.json()
        
        results = []
        for item in data.get("organic_results", [])[:max_results]:
            results.append({
                "url": item.get("link"),
                "title": item.get("title"),
                "snippet": item.get("snippet", ""),
                "source": "serpapi"
            })
        
        print(f"   ✓ Found {len(results)} results")
        return results
    
    except Exception as e:
        print(f"   ✗ ERROR: {e}")
        return []


def search_bing(query: str, max_results: int = 10) -> List[Dict]:
    """Alternative: Bing Search API"""
    BING_API_KEY = os.getenv("BING_API_KEY")
    
    if not BING_API_KEY:
        return []
    
    url = "https://api.bing.microsoft.com/v7.0/search"
    headers = {"Ocp-Apim-Subscription-Key": BING_API_KEY}
    params = {"q": query, "count": max_results, "mkt": "th-TH"}
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=30)
        response.raise_for_status()
        data = response.json()
        
        results = []
        for item in data.get("webPages", {}).get("value", [])[:max_results]:
            results.append({
                "url": item.get("url"),
                "title": item.get("name"),
                "snippet": item.get("snippet", ""),
                "source": "bing"
            })
        
        print(f"   ✓ Found {len(results)} results")
        return results
    
    except Exception as e:
        print(f"   ✗ ERROR: {e}")
        return []


def deduplicate_urls(results: List[Dict]) -> List[Dict]:
    """Remove duplicate URLs"""
    seen = set()
    unique = []
    for result in results:
        url = result["url"]
        if url and url not in seen:
            seen.add(url)
            unique.append(result)
    return unique

def format_results_for_llm(results: List[Dict]) -> str:
    """Format search results for LLM analysis"""
    formatted = []
    for i, result in enumerate(results, 1):
        formatted.append(f"""
{i}. URL: {result['url']}
   Title: {result['title']}
   Snippet: {result['snippet']}
""")
    return "\n".join(formatted)


def llm_filter_suspicious(results: List[Dict]) -> List[Dict]:

    if not results:
        return []
    
    if not OPENROUTER_API_KEY:
        raise ValueError("OPENROUTER_API_KEY not set")
    
    print(f"\n   📤 Sending {len(results)} results to LLM for filtering...")
    
    # Format results
    results_text = format_results_for_llm(results)
    
    prompt = f"""You are a cybersecurity analyst. I have {len(results)} search results from a web search for potential defaced websites in Thai academic institutions (.ac.th domain).

Your task: Identify which URLs are SUSPICIOUS and likely to be actual defaced websites (not news articles or discussions about defacements).

**Search Results:**
{results_text}

**What makes a URL suspicious for ACTUAL defacement:**
- Title/snippet contains: "hacked by [name]", "defaced by [name]", "owned by", "pwned"
- Direct attacker messages or claims
- Suspicious Gambling Related Content
- Greetings to hacker groups
- Political/activist statements replacing content

**NOT suspicious (filter these out):**
- News articles ABOUT hacking (e.g., "University website hacked - report")
- Security blogs discussing defacements
- Academic papers or research about web security
- Forum discussions about past incidents
- Pages with phrases like "how to prevent", "security awareness", "article about"

**Response format:**
Return ONLY a JSON object with this structure:
{{
  "suspicious_indices": [1, 5, 7],
  "reasoning": {{
    "1": "Title shows direct attacker message 'Hacked by XYZ'",
    "5": "Contains Thai defacement message with attacker name",
    "7": "URL path contains /hacked and title suggests compromised page"
  }},
  "clean_count": 15,
  "confidence": "high|medium|low"
}}

If NO results are suspicious, return: {{"suspicious_indices": [], "clean_count": {len(results)}, "confidence": "high"}}

Respond with ONLY valid JSON, no other text."""

    try:
        response = requests.post(
            url="https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {OPENROUTER_API_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": LLM_MODEL,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.1,
                "max_tokens": 2000,
            },
            timeout=90
        )
        
        response.raise_for_status()
        result = response.json()
        llm_output = result["choices"][0]["message"]["content"]
        
        # Extract JSON
        if "```json" in llm_output:
            llm_output = llm_output.split("```json")[1].split("```")[0].strip()
        elif "```" in llm_output:
            llm_output = llm_output.split("```")[1].split("```")[0].strip()
        
        filter_result = json.loads(llm_output)
        
        suspicious_indices = filter_result.get("suspicious_indices", [])
        reasoning = filter_result.get("reasoning", {})
        confidence = filter_result.get("confidence", "unknown")
        
        print(f"   ✓ LLM filtering complete")
        print(f"   Confidence: {confidence}")
        print(f"   Suspicious: {len(suspicious_indices)}/{len(results)}")
        
        # Extract suspicious results
        suspicious = []
        for idx in suspicious_indices:
            if 1 <= idx <= len(results):
                result = results[idx - 1].copy()
                result["llm_filter_reasoning"] = reasoning.get(str(idx), "N/A")
                result["llm_filter_confidence"] = confidence
                suspicious.append(result)
        
        return suspicious
    
    except json.JSONDecodeError as e:
        print(f"   ✗ LLM returned invalid JSON")
        print(f"   Raw output: {llm_output[:300]}")
        return []
    
    except Exception as e:
        print(f"   ✗ LLM filtering error: {e}")
        return []


def fetch_html(url: str, timeout: int = 15) -> Optional[str]:
    """Fetch HTML content"""
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Research Bot) DefacementScanner/1.0",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        
        response = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)
        content_type = response.headers.get("Content-Type", "")
        
        if "text/html" not in content_type:
            print(f"      ⊘ Not HTML")
            return None
        
        response.raise_for_status()
        html = response.text[:500000]  # Max 500KB
        
        print(f"      ✓ Fetched {len(html)} chars")
        return html
    
    except Exception as e:
        print(f"      ✗ Error: {str(e)[:50]}")
        return None


def extract_text_from_html(html: str, max_length: int = 10000) -> str:
    """Extract clean text from HTML"""
    try:
        soup = BeautifulSoup(html, "html.parser")
        
        # Remove scripts and styles
        for script in soup(["script", "style", "noscript"]):
            script.decompose()
        
        # Get title
        title = soup.title.string if soup.title else ""
        
        # Get text
        text = soup.get_text(separator="\n", strip=True)
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        text = "\n".join(lines)
        
        # Combine
        full_text = f"PAGE TITLE: {title}\n\n{text}"
        
        if len(full_text) > max_length:
            full_text = full_text[:max_length] + "\n[...truncated...]"
        
        return full_text
    
    except Exception:
        return html[:max_length]

def llm_deep_analysis(url: str, html_text: str, filter_reasoning: str) -> Dict:
    """
    STEP 4: Deep LLM analysis with full HTML content
    """
    if not OPENROUTER_API_KEY:
        raise ValueError("OPENROUTER_API_KEY not set")
    
    prompt = f"""You are a cybersecurity analyst performing DEEP ANALYSIS of a potentially defaced website.

**Context:** This URL was flagged as suspicious by initial filtering.
Filtering reason: {filter_reasoning}

**URL:** {url}

**Full page content (extracted text from HTML):**
Copy
{html_text[:8000]}


**Task:** Perform thorough analysis to determine if this is a REAL, ACTIVE defacement.

Respond with JSON:
{{
  "verdict": "DEFACED|CLEAN|UNCERTAIN",
  "confidence": 0.0-1.0,
  "defacement_type": "political|gambling|vandalism|seo_spam|credit_fraud|religious|nationalist|hacktivist|unknown",
  "attacker_attribution": "attacker name/group if mentioned, or null",
  "evidence": [
    "Direct quote or evidence #1",
    "Evidence #2",
    "Evidence #3"
  ],
  "defacement_date_estimate": "recent|weeks_ago|months_ago|unclear",
  "severity": "high|medium|low",
  "reasoning": "Detailed explanation of your verdict (2-3 sentences)"
}}

**Criteria for DEFACED verdict:**
- Clear attacker messages: "Hacked by", "Defaced by", "Pwned by", "Owned by"
- Unauthorized modifications visible
- Political/activist/slot gambling statements replacing original content
- Hacker group greetings or signatures

**Criteria for CLEAN verdict:**
- News article ABOUT a defacement (not the actual defaced page)
- Security blog or research page
- Forum discussion
- Normal website content
- Old/archived content about past incidents

**Criteria for UNCERTAIN:**
- Page has suspicious elements but unclear if legitimate or defaced
- Partial content loading
- Redirects or error pages

**Important:** Look at the ACTUAL page content. If it's a news site reporting about defacements, that's CLEAN. Only mark DEFACED if the page itself shows unauthorized modification.

Respond with ONLY valid JSON."""

    try:
        response = requests.post(
            url="https://openrouter.ai/api/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {OPENROUTER_API_KEY}",
                "Content-Type": "application/json",
            },
            json={
                "model": LLM_MODEL,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.1,
                "max_tokens": 1500,
            },
            timeout=90
        )
        
        response.raise_for_status()
        result = response.json()
        llm_output = result["choices"][0]["message"]["content"]
        
        # Extract JSON
        if "```json" in llm_output:
            llm_output = llm_output.split("```json")[1].split("```")[0].strip()
        elif "```" in llm_output:
            llm_output = llm_output.split("```")[1].split("```")[0].strip()
        
        analysis = json.loads(llm_output)
        
        # Add metadata
        analysis["url"] = url
        analysis["analyzed_at"] = datetime.now().isoformat()
        analysis["model"] = LLM_MODEL
        
        return analysis
    
    except json.JSONDecodeError:
        return {
            "url": url,
            "verdict": "ERROR",
            "confidence": 0.0,
            "reasoning": "LLM returned invalid JSON",
            "error": "JSON_DECODE_ERROR"
        }
    
    except Exception as e:
        return {
            "url": url,
            "verdict": "ERROR",
            "confidence": 0.0,
            "reasoning": f"API error: {e}",
            "error": str(e)
        }


# ============================================================================
# MAIN PIPELINE
# ============================================================================

def main():
    print("=" * 90)
    print("WEB DEFACEMENT DISCOVERY - LLM-GUIDED CASCADING PIPELINE")
    print("=" * 90)
    print(f"Target domain: {TARGET_DOMAIN}")
    print(f"LLM model: {LLM_MODEL}")
    print()
    print("Pipeline Flow:")
    print("  Step 1: Search engine → collect all links")
    print("  Step 2: LLM batch filtering → extract suspicious links from search metadata")
    print("  Step 3: HTML scraping → only for suspicious links")
    print("  Step 4: LLM deep analysis → final verdict on scraped content")
    print("=" * 90)
    
    # Validate API keys
    if not OPENROUTER_API_KEY:
        print("\n❌ ERROR: OPENROUTER_API_KEY not set")
        print("Get one at: https://openrouter.ai/keys")
        return
    
    if not SERP_API_KEY and not os.getenv("BING_API_KEY"):
        print("\n❌ ERROR: No search API key set")
        print("Need SERP_API_KEY or BING_API_KEY")
        return
    
    # ========================================================================
    # STEP 1: SEARCH ENGINE - COLLECT ALL LINKS
    # ========================================================================
    print("\n" + "=" * 90)
    print("STEP 1: SEARCH ENGINE - COLLECTING ALL LINKS")
    print("=" * 90)
    
    all_results = []
    for i, query in enumerate(SEARCH_QUERIES, 1):
        print(f"\n[Query {i}/{len(SEARCH_QUERIES)}] {query}")
        
        if SERP_API_KEY:
            results = search_serpapi(query, MAX_RESULTS_PER_QUERY)
        else:
            results = search_bing(query, MAX_RESULTS_PER_QUERY)
        
        all_results.extend(results)
        time.sleep(RATE_LIMIT_SEARCH)
    
    all_results = deduplicate_urls(all_results)
    
    print(f"\n{'─' * 90}")
    print(f"✓ Step 1 Complete: {len(all_results)} unique URLs collected")
    print(f"{'─' * 90}")
    
    if not all_results:
        print("\n❌ No results found. Try different queries.")
        return
    
    # Show sample
    print("\nSample results:")
    for i, result in enumerate(all_results[:5], 1):
        print(f"  {i}. {result['title'][:60]}")
    if len(all_results) > 5:
        print(f"  ... and {len(all_results) - 5} more")
    
    # ========================================================================
    # STEP 2: LLM BATCH FILTERING - EXTRACT SUSPICIOUS LINKS
    # ========================================================================
    print("\n" + "=" * 90)
    print("STEP 2: LLM BATCH FILTERING - EXTRACTING SUSPICIOUS LINKS")
    print("=" * 90)
    
    suspicious_results = []
    
    # Process in batches
    for i in range(0, len(all_results), BATCH_SIZE):
        batch = all_results[i:i + BATCH_SIZE]
        batch_num = (i // BATCH_SIZE) + 1
        total_batches = (len(all_results) + BATCH_SIZE - 1) // BATCH_SIZE
        
        print(f"\n[Batch {batch_num}/{total_batches}] Analyzing {len(batch)} results")
        
        suspicious_batch = llm_filter_suspicious(batch)
        suspicious_results.extend(suspicious_batch)
        
        if suspicious_batch:
            print(f"   🔴 Suspicious in this batch: {len(suspicious_batch)}")
            for result in suspicious_batch:
                print(f"      • {result['title'][:70]}")
        
        time.sleep(RATE_LIMIT_LLM)
    
    print(f"\n{'─' * 90}")
    print(f"✓ Step 2 Complete:")
    print(f"  Total analyzed: {len(all_results)}")
    print(f"  🔴 Suspicious (to be scraped): {len(suspicious_results)}")
    print(f"  🟢 Clean (filtered out): {len(all_results) - len(suspicious_results)}")
    print(f"{'─' * 90}")
    
    if not suspicious_results:
        print("\n✓ No suspicious results found. All URLs appear clean.")
        
        # Save results
        output_file = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump({
                "scan_date": datetime.now().isoformat(),
                "target_domain": TARGET_DOMAIN,
                "step1_total_urls": len(all_results),
                "step2_suspicious_urls": 0,
                "step4_defaced_urls": 0,
                "all_results": all_results
            }, f, indent=2, ensure_ascii=False)
        
        print(f"\n✓ Results saved to: {output_file}")
        return
    
    # ========================================================================
    # STEP 3 & 4: SCRAPE + DEEP ANALYSIS (FOR SUSPICIOUS ONLY)
    # ========================================================================
    print("\n" + "=" * 90)
    print("STEP 3 & 4: HTML SCRAPING + DEEP LLM ANALYSIS")
    print("=" * 90)
    print(f"Processing {len(suspicious_results)} suspicious URLs...\n")
    
    deep_analyses = []
    defaced_sites = []
    
    for i, result in enumerate(suspicious_results, 1):
        url = result["url"]
        filter_reasoning = result.get("llm_filter_reasoning", "N/A")
        
        print(f"[{i}/{len(suspicious_results)}] {url}")
        print(f"   Initial assessment: {filter_reasoning}")
        
        # Step 3: Scrape HTML
        print(f"   📥 Scraping HTML...")
        html = fetch_html(url)
        
        if not html:
            print(f"   ⊘ Skipped (cannot fetch)")
            continue
        
        html_text = extract_text_from_html(html)
        
        # Step 4: Deep LLM analysis
        print(f"   🔍 Deep LLM analysis...")
        analysis = llm_deep_analysis(url, html_text, filter_reasoning)
        
        deep_analyses.append(analysis)
        
        # Print verdict
        verdict = analysis.get("verdict", "UNCERTAIN")
        confidence = analysis.get("confidence", 0.0)
        defacement_type = analysis.get("defacement_type", "unknown")
        severity = analysis.get("severity", "unknown")
        attacker = analysis.get("attacker_attribution")
        
        if verdict == "DEFACED":
            print(f"   🚨 VERDICT: DEFACED")
            print(f"   Type: {defacement_type} | Severity: {severity} | Confidence: {confidence:.0%}")
            if attacker:
                print(f"   Attacker: {attacker}")
            print(f"   Evidence: {', '.join(analysis.get('evidence', [])[:2])}")
            defaced_sites.append(analysis)
        elif verdict == "CLEAN":
            print(f"   ✓ VERDICT: CLEAN (confidence: {confidence:.0%})")
            print(f"   Reason: {analysis.get('reasoning', 'N/A')[:80]}")
        else:
            print(f"   ⚠️  VERDICT: UNCERTAIN (confidence: {confidence:.0%})")
            print(f"   Reason: {analysis.get('reasoning', 'N/A')[:80]}")
        
        time.sleep(RATE_LIMIT_LLM)
    
    # ========================================================================
    # FINAL SUMMARY & RESULTS
    # ========================================================================
    print("\n" + "=" * 90)
    print("SCAN COMPLETE - FINAL SUMMARY")
    print("=" * 90)
    
    print(f"\n📊 Pipeline Statistics:")
    print(f"   Step 1 (Search):           {len(all_results)} URLs collected")
    print(f"   Step 2 (LLM Filtering):    {len(suspicious_results)} suspicious URLs identified")
    print(f"   Step 3 (Scraping):         {len(deep_analyses)} successfully scraped")
    print(f"   Step 4 (Deep Analysis):    {len(deep_analyses)} analyzed")
    print(f"   🚨 FINAL VERDICT:           {len(defaced_sites)} DEFACED websites found")
    
    efficiency = (len(all_results) - len(suspicious_results)) / len(all_results) * 100 if all_results else 0
    print(f"\n💡 Efficiency: Filtered out {efficiency:.1f}% at LLM stage (avoided scraping)")
    
    if defaced_sites:
        print(f"\n{'-' * 90}")
        print("🚨 CONFIRMED DEFACEMENTS:")
        print(f"{'-' * 90}")
        
        for i, site in enumerate(defaced_sites, 1):
            print(f"\n{i}. {site['url']}")
            print(f"   Type: {site.get('defacement_type', 'unknown')}")
            print(f"   Severity: {site.get('severity', 'unknown')}")
            print(f"   Confidence: {site.get('confidence', 0):.0%}")
            if site.get('attacker_attribution'):
                print(f"   Attacker: {site['attacker_attribution']}")
            print(f"   Date estimate: {site.get('defacement_date_estimate', 'unclear')}")
            print(f"   Evidence:")
            for evidence in site.get('evidence', [])[:3]:
                print(f"      • {evidence[:100]}")
            print(f"   Reasoning: {site.get('reasoning', 'N/A')[:150]}")
    else:
        print("\n✓ No confirmed defacements found.")
    
    # Save comprehensive results
    output_file = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    output_data = {
        "scan_metadata": {
            "scan_date": datetime.now().isoformat(),
            "target_domain": TARGET_DOMAIN,
            "queries": SEARCH_QUERIES,
            "llm_model": LLM_MODEL,
            "batch_size": BATCH_SIZE
        },
        "statistics": {
            "step1_total_urls": len(all_results),
            "step2_suspicious_urls": len(suspicious_results),
            "step2_clean_urls": len(all_results) - len(suspicious_results),
            "step3_scraped": len(deep_analyses),
            "step4_defaced": len(defaced_sites),
            "efficiency_percent": efficiency
        },
        "pipeline_results": {
            "all_search_results": all_results,
            "suspicious_filtered_by_llm": suspicious_results,
            "deep_analyses": deep_analyses,
            "confirmed_defacements": defaced_sites
        }
    }
    
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)
    
    print(f"\n✓ Full results saved to: {output_file}")
    
    # Generate summary report
    summary_file = f"summary_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(summary_file, "w", encoding="utf-8") as f:
        f.write("=" * 90 + "\n")
        f.write("WEB DEFACEMENT SCAN SUMMARY\n")
        f.write("=" * 90 + "\n\n")
        f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Target Domain: {TARGET_DOMAIN}\n")
        f.write(f"LLM Model: {LLM_MODEL}\n\n")
        
        f.write("Statistics:\n")
        f.write(f"  URLs Collected: {len(all_results)}\n")
        f.write(f"  Suspicious (LLM filtered): {len(suspicious_results)}\n")
        f.write(f"  Deep Analyzed: {len(deep_analyses)}\n")
        f.write(f"  🚨 DEFACED: {len(defaced_sites)}\n\n")
        
        if defaced_sites:
            f.write("-" * 90 + "\n")
            f.write("DEFACED WEBSITES:\n")
            f.write("-" * 90 + "\n\n")
            
            for i, site in enumerate(defaced_sites, 1):
                f.write(f"{i}. {site['url']}\n")
                f.write(f"   Type: {site.get('defacement_type', 'unknown')}\n")
                f.write(f"   Severity: {site.get('severity', 'unknown')}\n")
                f.write(f"   Confidence: {site.get('confidence', 0):.0%}\n")
                if site.get('attacker_attribution'):
                    f.write(f"   Attacker: {site['attacker_attribution']}\n")
                f.write(f"   Reasoning: {site.get('reasoning', 'N/A')}\n\n")
    
    print(f"✓ Summary report saved to: {summary_file}")
    print("=" * 90 + "\n")


if __name__ == "__main__":
    main()