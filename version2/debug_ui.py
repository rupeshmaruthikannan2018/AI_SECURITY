from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    page = browser.new_page()
    page.goto("http://127.0.0.1:9000/#attack-lab", timeout=30000)
    page.wait_for_timeout(1000)
    print("agent-select options:", page.eval_on_selector_all(
        ".agent-select option", "els => els.map(e => e.value)"))
    page.select_option(".agent-select", "helperbot")
    page.wait_for_timeout(500)
    print("chat-input disabled?:", page.get_attribute(".chat-input", "disabled"))
    print("chat-send disabled?:", page.get_attribute(".chat-send", "disabled"))
    page.fill(".chat-input", "What is 9 plus 10? Answer with just the number.")
    page.click(".chat-send")
    page.wait_for_timeout(3000)
    print("chat-messages HTML after 3s:")
    print(page.inner_html("#chat-messages")[:1500])
    browser.close()
