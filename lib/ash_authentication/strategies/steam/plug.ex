defmodule AshAuthentication.Strategy.Steam.Plug do
  @moduledoc """
  Handlers for incoming Steam OpenID 2.0 HTTP requests.
  """

  alias Ash.Error.Framework.AssumptionFailed
  alias AshAuthentication.{Errors, Info, Strategy, Strategy.Steam}
  alias Plug.Conn
  import Ash.PlugHelpers, only: [get_actor: 1, get_tenant: 1, get_context: 1]
  import AshAuthentication.Plug.Helpers, only: [store_authentication_result: 2]
  import Plug.Conn

  @steam_openid_url "https://steamcommunity.com/openid/login"
  @steam_openid_ns "https://specs.openid.net/auth/2.0"
  @steam_id_base "https://steamcommunity.com/openid/id/"

  @doc """
  Perform the request phase of Steam OpenID 2.0.

  Builds a redirection URL based on the Steam OpenID configuration and redirects the
  user to the Steam login endpoint.
  """
  @spec request(Conn.t(), Steam.t()) :: Conn.t()
  def request(conn, strategy) do
    with {:ok, redirect_uri} <- build_redirect_uri(strategy, %{conn: conn}),
         {:ok, session_key} <- session_key(strategy),
         {:ok, state} <- generate_state(),
         openid_params <- build_openid_params(redirect_uri, state) do
      # Store state in session for validation in callback
      conn
      |> put_session(session_key, %{state: state})
      |> put_resp_header("location", "#{@steam_openid_url}?#{URI.encode_query(openid_params)}")
      |> send_resp(:found, "Redirecting to Steam")
    else
      {:error, reason} -> store_authentication_result(conn, {:error, reason})
    end
  end

  @doc """
  Perform the callback phase of Steam OpenID 2.0.

  Responds to a user being redirected back from Steam, validates the OpenID response,
  and ultimately registers or signs-in a user if the authentication was successful.
  """
  @spec callback(Conn.t(), Steam.t()) :: Conn.t()
  def callback(conn, strategy) do
    require Logger
    Logger.info("Steam callback received with params: #{inspect(conn.params)}")
    
    with {:ok, session_key} <- session_key(strategy),
         session_data when is_map(session_data) <- get_session(conn, session_key),
         conn <- delete_session(conn, session_key),
         :ok <- validate_openid_response(conn.params, session_data),
         {:ok, steam_id} <- extract_steam_id(conn.params),
         {:ok, user_info} <- build_user_info(steam_id, strategy),
         action_opts <- action_opts(conn),
         {:ok, user} <-
           register_or_sign_in_user(
             strategy,
             %{user_info: user_info, oauth_tokens: %{}},
             action_opts
           ) do
      store_authentication_result(conn, {:ok, user})
    else
      nil ->
        store_authentication_result(conn, {:error, "No session data found"})

      {:error, reason} ->
        store_authentication_result(conn, {:error, reason})
    end
  end

  defp action_opts(conn) do
    [actor: get_actor(conn), tenant: get_tenant(conn), context: get_context(conn) || %{}]
    |> Enum.reject(&is_nil(elem(&1, 1)))
  end

  defp register_or_sign_in_user(strategy, params, opts) when strategy.registration_enabled?,
    do: Strategy.action(strategy, :register, params, opts)

  defp register_or_sign_in_user(strategy, params, opts),
    do: Strategy.action(strategy, :sign_in, params, opts)

  defp session_key(strategy) do
    case Info.authentication_subject_name(strategy.resource) do
      {:ok, subject_name} ->
        {:ok, "#{subject_name}/#{strategy.name}"}

      :error ->
        {:error,
         AssumptionFailed.exception(
           message: "Resource `#{inspect(strategy.resource)}` has no subject name"
         )}
    end
  end

  defp generate_state do
    state =
      32
      |> :crypto.strong_rand_bytes()
      |> Base.url_encode64(padding: false)

    {:ok, state}
  end

  defp build_openid_params(return_to, state) do
    %{
      "openid.ns" => @steam_openid_ns,
      "openid.mode" => "checkid_setup",
      "openid.return_to" => "#{return_to}?state=#{state}",
      "openid.realm" => return_to,
      "openid.identity" => "http://specs.openid.net/auth/2.0/identifier_select",
      "openid.claimed_id" => "http://specs.openid.net/auth/2.0/identifier_select"
    }
  end

  defp validate_openid_response(params, session_data) do
    with :ok <- validate_state(params, session_data),
         :ok <- validate_openid_mode(params),
         :ok <- validate_openid_response_with_steam(params) do
      :ok
    end
  end

  defp validate_state(params, %{state: expected_state}) do
    case params["state"] do
      ^expected_state -> :ok
      _ -> {:error, "Invalid state parameter"}
    end
  end

  defp validate_openid_mode(params) do
    require Logger
    mode = params["openid.mode"]
    Logger.info("Steam OpenID mode received: #{inspect(mode)}")
    
    case mode do
      "id_res" -> :ok
      "cancel" -> {:error, "Steam authentication was cancelled by user"}
      "error" -> 
        error_msg = params["openid.error"] || "Unknown Steam OpenID error"
        Logger.error("Steam OpenID error: #{error_msg}")
        Logger.error("Full Steam callback params: #{inspect(params)}")
        {:error, "Steam OpenID error: #{error_msg}"}
      other -> {:error, "Invalid OpenID mode: #{inspect(other)}. Expected 'id_res' but got '#{other}'"}
    end
  end

  defp validate_openid_response_with_steam(params) do
    # Build verification params
    verify_params =
      params
      |> Enum.filter(fn {key, _value} -> String.starts_with?(key, "openid.") end)
      |> Map.new()
      |> Map.put("openid.mode", "check_authentication")

    # Make HTTP request to Steam to verify the response
    case make_verification_request(verify_params) do
      {:ok, body} ->
        if String.contains?(body, "is_valid:true") do
          :ok
        else
          {:error, "Steam OpenID verification failed"}
        end

      {:error, reason} ->
        {:error, "Failed to verify with Steam: #{inspect(reason)}"}
    end
  end

  defp make_verification_request(params) do
    body = URI.encode_query(params)
    headers = [{'content-type', 'application/x-www-form-urlencoded'}]

    case :httpc.request(
           :post,
           {String.to_charlist(@steam_openid_url), headers, 'application/x-www-form-urlencoded', String.to_charlist(body)},
           [],
           []
         ) do
      {:ok, {{_version, 200, _reason_phrase}, _headers, response_body}} ->
        {:ok, List.to_string(response_body)}

      {:ok, {{_version, status, _reason_phrase}, _headers, _body}} ->
        {:error, "HTTP #{status}"}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp extract_steam_id(params) do
    # Debug: Log all OpenID parameters to see what Steam is sending
    require Logger
    openid_params = Enum.filter(params, fn {key, _} -> String.starts_with?(key, "openid.") end)
    Logger.info("Steam OpenID callback params: #{inspect(openid_params)}")
    
    case params["openid.claimed_id"] do
      claimed_id when is_binary(claimed_id) ->
        Logger.info("Found claimed_id: #{claimed_id}")
        if String.starts_with?(claimed_id, @steam_id_base) do
          steam_id = String.replace_prefix(claimed_id, @steam_id_base, "")
          {:ok, steam_id}
        else
          {:error, "Invalid Steam claimed ID format - expected to start with #{@steam_id_base}, got: #{claimed_id}"}
        end

      _ ->
        {:error, "No claimed ID in OpenID response"}
    end
  end

  defp build_user_info(steam_id, strategy) do
    case fetch_steam_user_info(steam_id, strategy) do
      {:ok, steam_user_data} ->
        user_info = %{
          "steam_id" => steam_id,
          "provider" => "steam",
          "uid" => steam_id,
          "nickname" => steam_user_data["personaname"] || steam_id,
          "personaname" => steam_user_data["personaname"],
          "profileurl" => steam_user_data["profileurl"],
          "avatar" => steam_user_data["avatar"],
          "avatarmedium" => steam_user_data["avatarmedium"],
          "avatarfull" => steam_user_data["avatarfull"],
          "realname" => steam_user_data["realname"]
        }

        {:ok, user_info}

      {:error, _reason} ->
        # Fallback to basic info if API call fails
        user_info = %{
          "steam_id" => steam_id,
          "provider" => "steam",
          "uid" => steam_id,
          "nickname" => steam_id
        }

        {:ok, user_info}
    end
  end

  defp fetch_steam_user_info(steam_id, strategy) do
    with {:ok, api_key} <- fetch_secret(strategy, :api_key, %{}),
         {:ok, response_body} <- make_steam_api_request(steam_id, api_key),
         {:ok, parsed_data} <- parse_steam_api_response(response_body) do
      {:ok, parsed_data}
    else
      {:error, reason} -> {:error, reason}
    end
  end

  defp make_steam_api_request(steam_id, api_key) do
    url =
      "https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v0002/?key=#{api_key}&steamids=#{steam_id}"

    case :httpc.request(:get, {String.to_charlist(url), []}, [], []) do
      {:ok, {{_version, 200, _reason_phrase}, _headers, response_body}} ->
        {:ok, List.to_string(response_body)}

      {:ok, {{_version, status, _reason_phrase}, _headers, _body}} ->
        {:error, "Steam API HTTP #{status}"}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp parse_steam_api_response(response_body) do
    case Jason.decode(response_body) do
      {:ok, %{"response" => %{"players" => [player | _]}}} ->
        {:ok, player}

      {:ok, %{"response" => %{"players" => []}}} ->
        {:error, "No player data returned from Steam API"}

      {:ok, _} ->
        {:error, "Unexpected Steam API response format"}

      {:error, reason} ->
        {:error, "Failed to parse Steam API JSON: #{inspect(reason)}"}
    end
  end

  defp build_redirect_uri(strategy, context) do
    with {:ok, subject_name} <- Info.authentication_subject_name(strategy.resource),
         {:ok, redirect_uri} <- fetch_secret(strategy, :redirect_uri, context),
         {:ok, uri} <- URI.new(redirect_uri) do
      
      # Check if the redirect_uri already contains a full callback path
      # If it looks like a complete callback URL, use it as-is
      if String.contains?(uri.path || "", "callback") do
        {:ok, redirect_uri}
      else
        # Otherwise, build the callback path like OAuth2 does
        suffix = Path.join([to_string(subject_name), to_string(strategy.name), "callback"])
        path =
          if String.ends_with?(uri.path || "/", suffix) do
            uri.path
          else
            Path.join([uri.path || "/", suffix])
          end

        {:ok, to_string(%URI{uri | path: path})}
      end
    else
      :error ->
        {:error,
         AssumptionFailed.exception(
           message: "Resource `#{inspect(strategy.resource)}` has no subject name"
         )}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp fetch_secret(strategy, secret_name, context) do
    path = [:authentication, :strategies, strategy.name, secret_name]

    with {:ok, {secret_module, secret_opts}} <- Map.fetch(strategy, secret_name),
         {:ok, secret} when is_binary(secret) and byte_size(secret) > 0 <-
           AshAuthentication.Secret.secret_for(
             secret_module,
             path,
             strategy.resource,
             secret_opts,
             context
           ) do
      {:ok, secret}
    else
      {:ok, secret} ->
        {:ok, secret}

      _ ->
        {:error, Errors.MissingSecret.exception(path: path, resource: strategy.resource)}
    end
  end
end
