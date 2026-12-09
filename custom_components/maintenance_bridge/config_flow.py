"""Bind a dedicated non-admin user and the local broker credential."""

import re
import voluptuous as vol
from homeassistant import config_entries
from homeassistant.helpers.selector import (
    SelectOptionDict, SelectSelector, SelectSelectorConfig, TextSelector,
    TextSelectorConfig, TextSelectorType,
)

from .const import DOMAIN


class MaintenanceBridgeConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        users = [user for user in await self.hass.auth.async_get_users()
                 if user.is_active and not user.is_admin and not user.system_generated]
        if not users:
            return self.async_abort(reason="no_users")
        errors = {}
        if user_input is not None:
            token = user_input["token"]
            if user_input["user_id"] not in {user.id for user in users}:
                errors["user_id"] = "invalid_user"
            elif not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", token):
                errors["token"] = "invalid_token"
            else:
                return self.async_create_entry(title="Maintenance Broker Bridge", data=user_input)
        return self.async_show_form(
            step_id="user", errors=errors,
            data_schema=vol.Schema({
                vol.Required("user_id"): SelectSelector(SelectSelectorConfig(options=[
                    SelectOptionDict(value=user.id, label=user.name or user.id) for user in users
                ])),
                vol.Required("token"): TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD)),
            }),
        )
