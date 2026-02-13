require 'omniauth/strategies/oauth2'
require 'uri'
require 'rack/utils'

module OmniAuth
  module Strategies
    class Slack < OmniAuth::Strategies::OAuth2
      option :name, "slack"

      option :client_options, {
        site: "https://slack.com",
        authorize_url: "/oauth/v2/authorize",
        token_url: "/api/oauth.v2.access"
      }

      option :user_scope, "chat:write,channels:read,groups:read,users:read,users:read.email,usergroups:read"

      def authorize_params
        super.tap do |params|
          params[:user_scope] = options[:user_scope]
          params.delete(:scope)
        end
      end

      def build_access_token
        code = request.params["code"]
        token_response = fetch_token(code)

        unless token_response["ok"]
          raise CallbackError.new(token_response["error"] || "slack_oauth_error")
        end

        @slack_token_response = token_response
        user_data = token_response["authed_user"]

        ::OAuth2::AccessToken.new(client, user_data["access_token"])
      end

      uid { slack_token_response.dig("authed_user", "id") }

      info do
        {
          name: slack_user.dig("profile", "real_name_normalized") || slack_user.dig("real_name"),
          email: slack_user.dig("profile", "email"),
          image: slack_user.dig("profile", "image_192"),
          team_id: slack_token_response.dig("team", "id"),
          team_name: slack_token_response.dig("team", "name")
        }
      end

      extra do
        {
          raw_info: slack_user,
          team: slack_token_response&.slice("team", "enterprise")
        }
      end

      def callback_url
        full_host + callback_path
      end

      private

      def slack_token_response
        @slack_token_response || {}
      end

      def slack_user
        @slack_user ||= fetch_user_info
      end

      def fetch_token(code)
        uri = URI("https://slack.com/api/oauth.v2.access")
        response = Net::HTTP.post_form(uri, {
          code: code,
          client_id: options.client_id,
          client_secret: options.client_secret,
          redirect_uri: callback_url
        })
        JSON.parse(response.body)
      end

      def fetch_user_info
        return {} unless access_token&.token

        uri = URI("https://slack.com/api/users.info")
        uri.query = URI.encode_www_form(user: uid)

        request = Net::HTTP::Get.new(uri)
        request["Authorization"] = "Bearer #{access_token.token}"

        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = true
        response = http.request(request)
        result = JSON.parse(response.body)

        result["ok"] ? result["user"] : {}
      end
    end
  end
end
