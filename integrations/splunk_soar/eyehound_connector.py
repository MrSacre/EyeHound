import os

import phantom.app as phantom
from phantom.action_result import ActionResult
from phantom.base_connector import BaseConnector

from eyehound import EyeHound, BloodHoundError, IDENTITY_ITEM, __version__

# Splunk SOAR app: the platform layer only. Every action returns the output of the library function as is (FUNCTIONS.md),
# one data item per object, with the object's name / objectid / kind / domain / tier_zero first.
MAX_OBJECTS = 10


def short(obj):
    return {k: obj.get(k) for k in ("name", "objectid", "kind", "domain", "tier_zero")}


def number(value, default):
    # SOAR sends numbers as int or float, and an empty optional field as nothing or ""
    if value in (None, ""):
        return default
    value = int(value)
    if value < 1:
        raise ValueError(f"must be 1 or more: {value}")
    return value


class EyeHoundConnector(BaseConnector):
    def initialize(self):
        config = self.get_config()
        # the platform proxy settings come as environment variables
        proxy = next((os.environ[k] for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")
                      if os.environ.get(k)), None)
        try:
            self._eh = EyeHound(config["base_url"], config["token_id"], config["token_key"],
                                verify=config.get("verify_server_cert", True), proxy=proxy,
                                timeout=number(config.get("timeout"), 60))
        except ValueError as e:
            return self.set_status(phantom.APP_ERROR, f"EyeHound: {e}")
        return phantom.APP_SUCCESS

    def handle_action(self, param):
        action = self.get_action_identifier()
        result = self.add_action_result(ActionResult(dict(param)))
        handler = getattr(self, f"_handle_{action}", None)
        if handler is None:
            return result.set_status(phantom.APP_ERROR, f"EyeHound: action {action} is not implemented")
        try:
            message = handler(param, result)
        except ValueError as e:
            return result.set_status(phantom.APP_ERROR, f"EyeHound: {e}")
        except BloodHoundError as e:
            hint = " Check the URL and the API token." if e.status in (401, 403) else ""
            return result.set_status(phantom.APP_ERROR, f"EyeHound: BloodHound API error: {e}.{hint}")
        except Exception as e:
            return result.set_status(phantom.APP_ERROR, f"EyeHound: {action} failed: {type(e).__name__}: {e}")
        return result.set_status(phantom.APP_SUCCESS, message)

    def _objects(self, param, result):
        # a name can give several objects (same login in two forests): one data item each, never a silent pick
        identifier = param.get("identifier")
        if not identifier:
            raise ValueError("identifier is required")
        found = self._eh.resolve(identifier, param.get("kind") or None)
        max_objects = number(param.get("max_objects"), MAX_OBJECTS)
        more = max(0, len(found) - max_objects)
        found = found[:max_objects]
        result.update_summary({"objects": len(found), "more_objects": more})
        return found

    def _message(self, param, result, found, what="object(s)"):
        if not found:
            return f"No BloodHound object found for {param.get('identifier')}"
        more = result.get_summary().get("more_objects")
        note = f", {more} more match: use kind, or a full name, to narrow" if more else ""
        return f"{len(found)} {what}{note}"

    def _handle_test_connectivity(self, param, result):
        self.save_progress(f"EyeHound {__version__}: connecting to BloodHound")
        self._eh.health()
        self.save_progress("Test Connectivity Passed")
        return "Test Connectivity Passed"

    def _handle_resolve(self, param, result):
        found = self._eh.resolve(param.get("identifier"), param.get("kind") or None)
        with_props = bool(param.get("properties", False))
        for o in found:
            result.add_data(dict(short(o), matched_on=o["matched_on"],
                                 **({"properties": o["properties"]} if with_props else {})))
        result.update_summary({"objects": len(found)})
        return self._message(param, result, found)

    def _handle_summary(self, param, result):
        found = self._objects(param, result)
        identities = param.get("identities", True)
        limit = number(param.get("limit"), 500)
        for o in found:
            result.add_data(self._eh.summary(o, identities=bool(identities), timeout=self._eh.timeout, limit=limit))
        return self._message(param, result, found, "card(s)")

    def _handle_identities(self, param, result):
        found = self._objects(param, result)
        accounts = [o for o in found if o["kind"] in ("user", "azuser")]
        for o in accounts:
            result.add_data(dict(short(o), identities=[{k: i[k] for k in IDENTITY_ITEM} for i in self._eh.identities(o)]))
        result.update_summary({"objects": len(accounts)})
        skipped = len(found) - len(accounts)
        return self._message(param, result, accounts, "account(s)") + (f", {skipped} not an account" if skipped else "")

    def _handle_footprint(self, param, result):
        found = self._eh.footprint(param.get("identifier"), param.get("kind") or None,
                                   strict=bool(param.get("strict", False)), limit=number(param.get("limit"), 200))
        for o in found:
            result.add_data(dict(short(o), match_type=o["match_type"], matches=o["matches"]))
        result.update_summary({"objects": len(found)})
        return f"{len(found)} object(s) mention {param.get('identifier')}" if found else \
            f"No object mentions {param.get('identifier')}"

    def _handle_path_to_tier0(self, param, result):
        found = self._objects(param, result)
        with_path = 0
        for o in found:
            r = self._eh.path_to_tier0(o, timeout=self._eh.timeout)
            with_path += r["path"] is not None
            result.add_data(dict(short(o), **r))
        result.update_summary({"with_path": with_path})
        return self._message(param, result, found)

    def _handle_relations(self, param, result):
        found = self._objects(param, result)
        names = [n.strip() for n in str(param.get("relations") or "").split(",") if n.strip()] or None
        limit = number(param.get("limit"), 500)
        supported = [o for o in found if o["kind"] in ("user", "computer", "group", "azuser")]
        for o in supported:
            result.add_data(dict(short(o), relations=self._eh.relations(o, names, limit=limit)))
        result.update_summary({"objects": len(supported)})
        skipped = len(found) - len(supported)
        return self._message(param, result, supported) + (f", {skipped} with no relation for its kind" if skipped else "")


def main():
    # local run: python3 eyehound_connector.py input.json (same JSON as a SOAR action run)
    import json
    import sys

    with open(sys.argv[1]) as f:
        connector = EyeHoundConnector()
        connector.print_progress_message = True
        print(connector._handle_action(json.dumps(json.load(f)), None))
    sys.exit(0)


if __name__ == "__main__":
    main()
