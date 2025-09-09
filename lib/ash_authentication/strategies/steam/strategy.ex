defimpl AshAuthentication.Strategy, for: AshAuthentication.Strategy.Steam do
  @moduledoc """
  Implementation of `AshAuthentication.Strategy` for
  `AshAuthentication.Strategy.Steam`.
  """

  alias Ash.Resource
  alias AshAuthentication.{Info, Strategy, Strategy.Steam}
  alias Plug.Conn

  @typedoc "The request phases supported by this strategy"
  @type phase :: :request | :callback

  @typedoc "The actions supported by this strategy"
  @type action :: :register | :sign_in

  @doc false
  @spec name(Steam.t()) :: atom
  def name(strategy), do: strategy.name

  @doc false
  @spec phases(Steam.t()) :: [phase]
  def phases(_), do: [:request, :callback]

  @doc false
  @spec actions(Steam.t()) :: [action]
  def actions(%Steam{registration_enabled?: true}), do: [:register]
  def actions(%Steam{registration_enabled?: false}), do: [:sign_in]

  @doc false
  @spec method_for_phase(Steam.t(), phase) :: Strategy.http_method()
  def method_for_phase(_, :request), do: :get
  def method_for_phase(_, :callback), do: :get

  @doc """
  Return a list of routes for use by the strategy.
  """
  @spec routes(Steam.t()) :: [Strategy.route()]
  def routes(strategy) do
    subject_name = Info.authentication_subject_name!(strategy.resource)

    [request: nil, callback: :callback]
    |> Enum.map(fn {phase, suffix} ->
      path =
        [subject_name, strategy.name, suffix]
        |> Enum.map(&to_string/1)
        |> Path.join()

      {"/#{path}", phase}
    end)
  end

  @doc """
  Handle HTTP requests.
  """
  @spec plug(Steam.t(), phase, Conn.t()) :: Conn.t()
  def plug(strategy, :request, conn), do: Steam.Plug.request(conn, strategy)
  def plug(strategy, :callback, conn), do: Steam.Plug.callback(conn, strategy)

  @doc """
  Perform actions.
  """
  @spec action(Steam.t(), action, map, keyword) :: {:ok, Resource.record()} | {:error, any}
  def action(strategy, :register, params, options),
    do: Steam.Actions.register(strategy, params, options)

  def action(strategy, :sign_in, params, options),
    do: Steam.Actions.sign_in(strategy, params, options)

  @doc false
  @spec tokens_required?(Steam.t()) :: boolean
  def tokens_required?(_), do: true
end
