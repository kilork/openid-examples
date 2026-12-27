use std::{convert::Infallible, env, net::SocketAddr, sync::Arc};

use cookie::time::Duration;
use log::{error, info};
use tokio::sync::RwLock;
use warp::{
    Filter, Rejection, Reply,
    http::{Response, StatusCode},
    reject,
};

use openid::{Client, Discovered, DiscoveredClient, Options, StandardClaims, Token, Userinfo};
use openid_examples::{
    INDEX_HTML,
    entity::{LoginAttempt, LoginAttempts, LoginQuery, Sessions, User},
};

type OpenIDClient = Client<Discovered, StandardClaims>;

const EXAMPLE_COOKIE: &str = "openid_warp_example";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenv::dotenv().ok();

    pretty_env_logger::init();

    let client_id = env::var("CLIENT_ID").expect("<client id> for your provider");
    let client_secret = env::var("CLIENT_SECRET").ok();
    let issuer_url =
        env::var("ISSUER").unwrap_or_else(|_| "https://accounts.google.com".to_string());
    let redirect = Some(host("/login/oauth2/code/oidc"));
    let issuer = reqwest::Url::parse(&issuer_url)?;
    let listen: SocketAddr = env::var("LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()?;

    info!("redirect: {redirect:?}");
    info!("issuer: {issuer}");

    let client = Arc::new(
        DiscoveredClient::discover(
            client_id,
            client_secret.unwrap_or_default(),
            redirect,
            issuer,
        )
        .await?,
    );

    info!("discovered config: {:?}", client.config());

    let with_client = |client: Arc<Client<_>>| warp::any().map(move || client.clone());

    let sessions = Arc::new(RwLock::new(Sessions::default()));
    let attempts = Arc::new(RwLock::new(LoginAttempts::default()));

    let with_sessions = |sessions: Arc<RwLock<Sessions>>| warp::any().map(move || sessions.clone());

    let with_attempts =
        |attempts: Arc<RwLock<LoginAttempts>>| warp::any().map(move || attempts.clone());

    let index = warp::path::end()
        .and(warp::get())
        .map(|| warp::reply::html(INDEX_HTML));

    let authorize = warp::path!("oauth2" / "authorization" / "oidc")
        .and(warp::get())
        .and(with_client(client.clone()))
        .and(with_attempts(attempts.clone()))
        .and_then(reply_authorize);

    let login = warp::path!("login" / "oauth2" / "code" / "oidc")
        .and(warp::get())
        .and(with_client(client.clone()))
        .and(warp::query::<LoginQuery>())
        .and(with_attempts(attempts))
        .and(with_sessions(sessions.clone()))
        .and_then(reply_login);

    let logout = warp::path!("logout")
        .and(warp::get())
        .and(with_client(client.clone()))
        .and(warp::cookie::optional(EXAMPLE_COOKIE))
        .and(with_sessions(sessions.clone()))
        .and_then(reply_logout);

    let api_account = warp::path!("api" / "account")
        .and(warp::get())
        .and(with_user(sessions))
        .map(|user: User| warp::reply::json(&user));

    let routes = index
        .or(authorize)
        .or(login)
        .or(logout)
        .or(api_account)
        .recover(handle_rejections);

    let logged_routes = routes.with(warp::log("openid_warp_example"));

    warp::serve(logged_routes).run(listen).await;

    Ok(())
}

/// Redeems the authorization code of the login started with `attempt`.
///
/// The code is redeemed with that login's own PKCE verifier, and the ID token
/// is checked against that login's own nonce, so a code or an ID token from
/// one login cannot complete another.
async fn request_token(
    oidc_client: &OpenIDClient,
    code: &str,
    attempt: &LoginAttempt,
) -> anyhow::Result<Option<(Token, Userinfo)>> {
    let bearer = oidc_client
        .request_token_pkce(code, Some(attempt.code_verifier()))
        .await?;
    let mut token: Token = bearer.into();

    if let Some(id_token) = token.id_token.as_mut() {
        oidc_client.decode_token(id_token)?;
        // Validates the issuer, audience, nonce and expiry, and binds the ID
        // token to the access token it was issued with through `at_hash`.
        oidc_client.validate_token_for_access_token(
            id_token,
            &token.bearer.access_token,
            Some(attempt.nonce()),
            None,
        )?;
    } else {
        return Ok(None);
    }

    let userinfo = oidc_client.request_userinfo(&token).await?;

    Ok(Some((token, userinfo)))
}

/// The session cookie: readable by the server only, sent by the browser on
/// same-site requests and on top-level navigations from other sites, which
/// the login callback is, and never over plain http.
fn session_cookie(id: &str) -> String {
    ::cookie::Cookie::build((EXAMPLE_COOKIE, id))
        .path("/")
        .http_only(true)
        .same_site(::cookie::SameSite::Lax)
        .secure(true)
        .build()
        .to_string()
}

async fn reply_login(
    oidc_client: Arc<OpenIDClient>,
    login_query: LoginQuery,
    attempts: Arc<RwLock<LoginAttempts>>,
    sessions: Arc<RwLock<Sessions>>,
) -> Result<impl warp::Reply, Infallible> {
    // The state is what binds the callback to the login this server started:
    // a code without a state the server issued, or with one that was already
    // used or expired, is not a login of ours.
    let Some(state) = login_query.state.as_deref() else {
        return response_unauthorized();
    };
    let Some(attempt) = attempts.write().await.take(state) else {
        return response_unauthorized();
    };
    let request_token = request_token(&oidc_client, &login_query.code, &attempt).await;
    match request_token {
        Ok(Some((token, user_info))) => {
            let id = uuid::Uuid::new_v4().to_string();

            let login = user_info.preferred_username.clone();
            let email = user_info.email.clone();

            let user = User {
                id: user_info.sub.clone(),
                login,
                last_name: user_info.family_name.clone(),
                first_name: user_info.name.clone(),
                email,
                activated: user_info.email_verified,
                image_url: user_info.picture.clone().map(|x| x.to_string()),
                lang_key: Some("en".to_string()),
                authorities: vec!["ROLE_USER".to_string()],
            };

            let authorization_cookie = session_cookie(&id);

            sessions
                .write()
                .await
                .map
                .insert(id, (user, token, user_info));

            // The browser is sent to a fixed page of this server: a redirect
            // target taken from the callback's query would let anyone choose
            // where a logged-in user lands.
            Ok(Response::builder()
                .status(StatusCode::FOUND)
                .header(warp::http::header::LOCATION, "/")
                .header(warp::http::header::SET_COOKIE, authorization_cookie)
                .body("")
                .unwrap())
        }
        Ok(None) => {
            error!("login error in call: no id_token found");

            response_unauthorized()
        }
        Err(err) => {
            error!("login error in call: {err:?}");

            response_unauthorized()
        }
    }
}

fn response_unauthorized() -> Result<Response<&'static str>, Infallible> {
    Ok(Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .body("")
        .unwrap())
}

async fn reply_logout(
    oidc_client: Arc<OpenIDClient>,
    session_id: Option<String>,
    sessions: Arc<RwLock<Sessions>>,
) -> Result<impl warp::Reply, Infallible> {
    let Some(id) = session_id else {
        return response_unauthorized();
    };

    let session_removed = sessions.write().await.map.remove(&id);

    if let Some(id_token) = session_removed.and_then(|(_, token, _)| token.bearer.id_token) {
        let authorization_cookie = ::cookie::Cookie::build((EXAMPLE_COOKIE, id))
            .path("/")
            .http_only(true)
            .same_site(::cookie::SameSite::Lax)
            .secure(true)
            .max_age(Duration::seconds(-1))
            .build()
            .to_string();

        let return_redirect_url = host("/");

        let redirect_url = oidc_client
            .config()
            .end_session_endpoint
            .clone()
            .map(|mut logout_provider_endpoint| {
                logout_provider_endpoint
                    .query_pairs_mut()
                    .append_pair("id_token_hint", &id_token)
                    .append_pair("post_logout_redirect_uri", &return_redirect_url);
                logout_provider_endpoint.to_string()
            })
            .unwrap_or_else(|| return_redirect_url);

        info!("logout redirect url: {redirect_url}");

        Ok(Response::builder()
            .status(StatusCode::FOUND)
            .header(warp::http::header::LOCATION, redirect_url)
            .header(warp::http::header::SET_COOKIE, authorization_cookie)
            .body("")
            .unwrap())
    } else {
        response_unauthorized()
    }
}

/// Starts a login: each one gets its own `state`, PKCE verifier and nonce,
/// which the callback in [reply_login] checks, so that one client shared by
/// all users still gives every user a login nobody else can complete or reuse.
async fn reply_authorize(
    oidc_client: Arc<OpenIDClient>,
    attempts: Arc<RwLock<LoginAttempts>>,
) -> Result<impl warp::Reply, Infallible> {
    // Unguessable by an attacker who wants to make a browser complete someone
    // else's login, and not a redirect target: the callback goes to a fixed
    // page of this server.
    let state = uuid::Uuid::new_v4().to_string();
    let nonce = uuid::Uuid::new_v4().to_string();

    // The authorization endpoint must use https unless the client opted in to
    // insecure endpoints; the client above was discovered over https, so an
    // error here means the provider's configuration changed underneath us.
    let (auth_url, pkce) = match oidc_client.auth_url_with_new_pkce(&Options {
        scope: Some("openid email profile".into()),
        state: Some(state.clone()),
        nonce: Some(nonce.clone()),
        ..Default::default()
    }) {
        Ok(url_and_pkce) => url_and_pkce,
        Err(err) => {
            error!("authorize: {err}");
            return response_unauthorized();
        }
    };
    attempts.write().await.start(state, pkce, nonce);

    // Not the url: it carries the state and the nonce of this login.
    info!("authorize: login started");

    redirect(auth_url.to_string())
}

/// A redirect to `location`, a url of this server or of the provider.
fn redirect(location: String) -> Result<Response<&'static str>, Infallible> {
    Ok(Response::builder()
        .status(StatusCode::FOUND)
        .header(warp::http::header::LOCATION, location)
        .body("")
        .unwrap())
}

#[derive(Debug)]
struct Unauthorized;

impl reject::Reject for Unauthorized {}

async fn extract_user(
    session_id: Option<String>,
    sessions: Arc<RwLock<Sessions>>,
) -> Result<User, Rejection> {
    if let Some(session_id) = session_id {
        if let Some((user, _, _)) = sessions.read().await.map.get(&session_id) {
            Ok(user.clone())
        } else {
            Err(warp::reject::custom(Unauthorized))
        }
    } else {
        Err(warp::reject::custom(Unauthorized))
    }
}

fn with_user(
    sessions: Arc<RwLock<Sessions>>,
) -> impl Filter<Extract = (User,), Error = Rejection> + Clone {
    warp::cookie::optional(EXAMPLE_COOKIE)
        .and(warp::any().map(move || sessions.clone()))
        .and_then(extract_user)
}

async fn handle_rejections(err: Rejection) -> Result<impl Reply, Infallible> {
    let code = if err.is_not_found() {
        StatusCode::NOT_FOUND
    } else if let Some(Unauthorized) = err.find() {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };

    Ok(warp::reply::with_status(warp::reply(), code))
}

/// This host is the address, where user would be redirected after initial authorization.
/// For DEV environment with WebPack this is usually something like `http://localhost:9000`.
/// We are using `http://localhost:8080` in all-in-one example.
pub fn host(path: &str) -> String {
    env::var("REDIRECT_URL").unwrap_or_else(|_| "http://localhost:8080".to_string()) + path
}
