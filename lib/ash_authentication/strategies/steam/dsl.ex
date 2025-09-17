defmodule AshAuthentication.Strategy.Steam.Dsl do
  @moduledoc """
  Defines the Spark DSL entity for the Steam OpenID 2.0 strategy.
  """

  alias AshAuthentication.Strategy.{Custom, Steam}
  alias Spark.Dsl.Entity

  @doc false
  @spec dsl :: Custom.entity()
  def dsl do
    secret_type = AshAuthentication.Dsl.secret_type()
    secret_doc = AshAuthentication.Dsl.secret_doc()

    %Entity{
      name: :steam,
      describe: "Steam OpenID 2.0 authentication",
      args: [{:optional, :name, :steam}],
      target: Steam,
      no_depend_modules: [
        :api_key,
        :redirect_uri,
        :identity_resource
      ],
      schema: [
        name: [
          type: :atom,
          doc: """
          Uniquely identifies the strategy.
          """,
          default: :steam
        ],
        api_key: [
          type: secret_type,
          doc:
            "The Steam Web API key. Required to fetch additional user information like display name and avatar. #{secret_doc}",
          required: true
        ],
        redirect_uri: [
          type: secret_type,
          doc:
            "The callback URI. Can be either a base URI (like 'https://my.app/') or a complete callback URL (like 'https://my.app/auth/steam/callback'). If a base URI is provided, '/user/steam/callback' will be appended. #{secret_doc}",
          required: true
        ],
        registration_enabled?: [
          type: :boolean,
          doc:
            "If enabled, new users will be able to register for your site when authenticating and not already present. If not, only existing users will be able to authenticate.",
          default: true
        ],
        register_action_name: [
          type: :atom,
          doc:
            "The name of the action to use to register a user, if `registration_enabled?` is `true`. Defaults to `register_with_steam`. See the \"Registration and Sign-in\" section of the strategy docs for more.",
          required: false
        ],
        sign_in_action_name: [
          type: :atom,
          doc:
            "The name of the action to use to sign in an existing user, if `sign_in_enabled?` is `true`. Defaults to `sign_in_with_steam`, which is generated for you by default. See the \"Registration and Sign-in\" section of the strategy docs for more information.",
          required: false
        ],
        identity_resource: [
          type: {:or, [{:behaviour, Ash.Resource}, {:in, [false]}]},
          doc:
            "The resource used to store user identities, or `false` to disable. See the User Identities section of the strategy docs for more.",
          default: false
        ],
        identity_relationship_name: [
          type: :atom,
          doc: "Name of the relationship to the provider identities resource",
          default: :identities
        ],
        identity_relationship_user_id_attribute: [
          type: :atom,
          doc:
            "The name of the destination (user_id) attribute on your provider identity resource. Only necessary if you've changed the `user_id_attribute_name` option of the provider identity.",
          default: :user_id
        ],
        icon: [
          type: :atom,
          doc:
            " The name of an icon to use in any potential UI. This is a *hint* for UI generators to use, and not in any way canonical.",
          required: false,
          default: :steam
        ]
      ]
    }
  end
end
