# mod_log.py - Plugin for proper logging using Python's logging module

import logging

# Setup logging for the plugin
plugin_log = logging.getLogger('mod_log')
plugin_log.setLevel(logging.INFO)
handler = logging.StreamHandler()
handler.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] [mod_log] %(message)s'))
plugin_log.addHandler(handler)

def handle_data(custom_logger, data, state):
    # Use standard logging instead of custom_logger
    plugin_log.info("Handling data: %s", data)
    # Optionally process data if needed, here just log and return unchanged
    plugin_log.debug("State: %s", state)
    plugin_log.info("Data processed successfully.")
    return data