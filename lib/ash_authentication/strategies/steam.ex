defmodule AshAuthentication.Strategy.Steam do
  alias __MODULE__.{Dsl, Transformer, Verifier}

  @moduledoc """
  Strategy for authenticating using Steam's OpenID 2.0 system.

  Steam provides authentication through the OpenID 2.0 protocol, which allows
  users to sign in using their Steam account credentials. This strategy handles
  the OpenID 2.0 flow and fetches additional user information from Steam's Web API.

  In order to use Steam authentication on your resource, it needs to meet
  the following minimum criteria:

  1. Have a primary key.
  2. Provide a strategy-specific action, either register or sign-in.
  3. Have a Steam Web API key (get one at: https://steamcommunity.com/dev/apikey).
  4. Provide configuration for API key, redirect URI and other Steam-specific settings.

  ## Example:

  ```elixir
  defmodule MyApp.Accounts.User do
    use Ash.Resource,
      extensions: [AshAuthentication],
      domain: MyApp.Accounts

    attributes do
      uuid_primary_key :id
      attribute :username, :string, allow_nil?: false
      attribute :steam_id, :string, allow_nil?: true
    end

    authentication do
      strategies do
        steam do
          api_key "your-steam-web-api-key"
          redirect_uri "https://my.app/auth/steam/callback"
        end
      end
    end
  end
  ```

  ## Actions

  When using Steam authentication you need to declare either a "register" or
  "sign-in" action. The reason for this is that it's not possible for us to
  know ahead of time how you want to manage the link between your user resources
  and the Steam user information.

  Both actions receive the following two arguments:

  1. `user_info` - a map with string keys containing Steam user information
     including the Steam ID extracted from the OpenID response.
  2. `oauth_tokens` - a map with string keys containing OpenID response data
     (kept for compatibility with OAuth2 patterns).

  ## User Identity Support

  Like OAuth2 strategies, you can specify an `identity_resource` in the DSL 
  configuration which points to a separate Ash resource which has the 
  `AshAuthentication.UserIdentity` extension present. This resource will be 
  used to store details of Steam authentication for each user.

  ## Example Actions

  ### Registration Action

  ```elixir
  create :register_with_steam do
    argument :user_info, :map, allow_nil?: false
    argument :oauth_tokens, :map, allow_nil?: false
    upsert? true
    upsert_identity :steam_id

    change AshAuthentication.GenerateTokenChange
    change AshAuthentication.Strategy.OAuth2.IdentityChange

    change fn changeset, _ctx ->
      user_info = Ash.Changeset.get_argument(changeset, :user_info)
      
      changeset
      |> Ash.Changeset.change_attribute(:steam_id, user_info["steam_id"])
      |> Ash.Changeset.change_attribute(:username, user_info["personaname"] || user_info["steam_id"])
    end
  end
  ```

  ### Sign-in Action

  ```elixir
  read :sign_in_with_steam do
    argument :user_info, :map, allow_nil?: false
    argument :oauth_tokens, :map, allow_nil?: false
    prepare AshAuthentication.Strategy.OAuth2.SignInPreparation

    filter expr(steam_id == get_path(^arg(:user_info), [:steam_id]))
  end
  ```
  """

  @struct_fields [
    api_key: nil,
    identity_relationship_name: :identities,
    identity_relationship_user_id_attribute: :user_id,
    identity_resource: false,
    icon: nil,
    name: nil,
    redirect_uri: nil,
    register_action_name: nil,
    registration_enabled?: true,
    resource: nil,
    sign_in_action_name: nil,
    strategy_module: __MODULE__
  ]

  defstruct @struct_fields

  alias AshAuthentication.Strategy.{Custom, Steam}

  use Custom, entity: Dsl.dsl()

  @type secret :: nil | String.t() | {module, keyword}

  @type t :: %Steam{
          api_key: secret,
          icon: nil | atom,
          identity_relationship_name: atom,
          identity_relationship_user_id_attribute: atom,
          identity_resource: module | false,
          name: atom,
          redirect_uri: secret,
          register_action_name: atom,
          registration_enabled?: boolean,
          resource: module,
          sign_in_action_name: atom,
          strategy_module: module
        }

  @doc false
  defdelegate dsl, to: Dsl
  defdelegate transform(strategy, dsl_state), to: Transformer
  defdelegate verify(strategy, dsl_state), to: Verifier
end
