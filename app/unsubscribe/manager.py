class SubscriptionManager:
    def __init__(self):
        self.promo_keywords = ['unsubscribe', 'view in browser', 'click here to opt out', 'mailing list']

    def is_subscription(self, headers, body):
        """
        Determines if an email is a subscription/newsletter.
        Checks for 'List-Unsubscribe' header and promotional content.
        """
        # Check headers first (most reliable)
        for header in headers:
            if header['name'].lower() == 'list-unsubscribe':
                return True
            if header['name'].lower() == 'precedence' and header['value'].lower() in ['bulk', 'list']:
                return True

        # Check body for common promotional keywords
        body_lower = body.lower()
        if any(kw in body_lower for kw in self.promo_keywords):
            return True

        return False

    def get_unsubscribe_link(self, headers, body):
        """Extracts the unsubscribe link or mailto from headers."""
        for header in headers:
            if header['name'].lower() == 'list-unsubscribe':
                # Often looks like: <https://...>, <mailto:...>
                value = header['value']
                return value.strip('<>')
        return None
