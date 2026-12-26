"""Config flow pour GoodHome integration."""
import logging
import voluptuous as vol

from homeassistant import config_entries
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.helpers.selector import TextSelector, TextSelectorConfig, TextSelectorType

from .goodhome_api import GoodHomeAPI

_LOGGER = logging.getLogger(__name__)

DOMAIN = "goodhome"

class GoodHomeConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for GoodHome."""

    VERSION = 1

    async def async_step_user(self, user_input=None):
        """Handle the initial step."""
        errors = {}

        if user_input is not None:
            email = user_input[CONF_EMAIL]
            password = user_input[CONF_PASSWORD]
            await self.async_set_unique_id(email)
            self._abort_if_unique_id_configured()
            try:
                
                # Tester la connexion
                api = GoodHomeAPI(None, None, email, password)
                success = await self.hass.async_add_executor_job(api.login)
                
                if success:
                    # Créer l'entrée de configuration
                    
                    return self.async_create_entry(
                        title="GoodHome",
                        data={
                            CONF_EMAIL: email,
                            CONF_PASSWORD: password,
                        },
                    )
                else:
                    errors["base"] = "invalid_auth"
                    
            except Exception as e:
                _LOGGER.error("GoodHome configuration failed (%s)", type(e).__name__)
                errors["base"] = "cannot_connect"

        # Afficher le formulaire
        data_schema = vol.Schema({
            vol.Required(CONF_EMAIL): TextSelector(TextSelectorConfig(type=TextSelectorType.EMAIL)),
            vol.Required(CONF_PASSWORD): TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD)),
        })

        return self.async_show_form(
            step_id="user",
            data_schema=data_schema,
            errors=errors,
        )

