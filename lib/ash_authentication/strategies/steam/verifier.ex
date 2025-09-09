defmodule AshAuthentication.Strategy.Steam.Verifier do
  @moduledoc """
  DSL verifier for steam strategies.
  """

  alias AshAuthentication.Strategy.Steam
  alias Spark.Error.DslError
  import AshAuthentication.Validations

  @doc false
  @spec verify(Steam.t(), map) :: :ok | {:error, Exception.t()}
  def verify(strategy, dsl_state) do
    with :ok <- validate_secret(strategy, :api_key),
         :ok <- validate_secret(strategy, :redirect_uri),
         :ok <- prevent_hijacking(dsl_state, strategy) do
      :ok
    end
  end

  defp prevent_hijacking(_dsl_state, %{registration_enabled?: false}), do: :ok

  defp prevent_hijacking(dsl_state, strategy) do
    case Enum.find(
           AshAuthentication.Info.authentication_strategies(dsl_state),
           fn other_strategy ->
             other_strategy.__struct__ == AshAuthentication.Strategy.Password &&
               other_strategy.registration_enabled?
           end
         ) do
      nil ->
        :ok

      password_strategy ->
        if has_confirmation_add_on?(dsl_state, password_strategy) do
          :ok
        else
          {:error,
           DslError.exception(
             path: [:authentication, :strategies, strategy.name],
             message: """
             If you have a steam strategy and a password strategy, you must also have a
             confirmation add-on that monitors the password's identity field.

             This is to prevent account hijacking. If the field used in your password strategy is not
             an email field, you can set `prevent_hijacking?: false` in your steam strategy.

             For more information, see the confirmation tutorial on hexdocs.
             """
           )}
        end
    end
  end

  defp has_confirmation_add_on?(dsl_state, password_strategy) do
    Enum.any?(AshAuthentication.Info.authentication_add_ons(dsl_state), fn add_on ->
      add_on.__struct__ == AshAuthentication.AddOn.Confirmation &&
        password_strategy.identity_field in add_on.monitor_fields
    end)
  end
end
