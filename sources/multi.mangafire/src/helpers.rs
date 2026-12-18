use crate::{
	API_PATH, BASE_URL,
	models::{ApiEntity, ApiTagsResponse},
	vrf,
};
use aidoku::{
	Result,
	alloc::{
		borrow::Cow,
		string::{String, ToString},
		vec::Vec,
	},
	helpers::uri::encode_uri_component,
	imports::net::{Request, Response},
	prelude::*,
};
use serde::de::DeserializeOwned;

pub fn api_request<'a>(path: &str, params: &[(Cow<'a, str>, Cow<'a, str>)]) -> Result<Request> {
	let mut path_and_query = format!("{API_PATH}{path}");
	for (position, (key, value)) in params.iter().enumerate() {
		path_and_query.push(if position == 0 { '?' } else { '&' });
		path_and_query.push_str(&encode_uri_component(key.as_ref()));
		path_and_query.push('=');
		path_and_query.push_str(&encode_uri_component(value.as_ref()));
	}

	let separator = if params.is_empty() { '?' } else { '&' };
	let vrf = vrf::sign(&path_and_query);
	Ok(
		Request::get(format!("{BASE_URL}{path_and_query}{separator}vrf={vrf}"))?
			.header("Accept", "application/json")
			.header("Referer", &format!("{BASE_URL}/")),
	)
}

/// Reads a JSON api response, decrypting it when the server marks it as encrypted.
pub fn parse_response<T: DeserializeOwned>(response: Response) -> Result<T> {
	let data = response.get_data()?;
	let data = if response.get_header("x-enc").as_deref() == Some("1") {
		vrf::decrypt(&data)?
	} else {
		data
	};
	Ok(serde_json::from_slice(&data)?)
}

pub fn send_api_request<T: DeserializeOwned>(
	path: &str,
	params: &[(Cow<'_, str>, Cow<'_, str>)],
) -> Result<T> {
	parse_response(api_request(path, params)?.send()?)
}

pub fn find_tag_id(keyword: &str, tag_type: &str) -> Result<Option<String>> {
	let response: ApiTagsResponse =
		send_api_request("/tags", &[("keyword".into(), keyword.into())])?;

	Ok(response
		.data
		.iter()
		.find(|tag| tag.tag_type == tag_type && tag.name.eq_ignore_ascii_case(keyword))
		.or_else(|| response.data.iter().find(|tag| tag.tag_type == tag_type))
		.map(|tag| tag.id.to_string()))
}

pub fn entity_titles(entities: Vec<ApiEntity>) -> Vec<String> {
	entities.into_iter().map(|entity| entity.name).collect()
}

pub fn api_tags(genres: Option<Vec<ApiEntity>>, themes: Option<Vec<ApiEntity>>) -> Vec<String> {
	let mut tags = Vec::new();
	if let Some(genres) = genres {
		tags.extend(entity_titles(genres));
	}
	if let Some(themes) = themes {
		tags.extend(entity_titles(themes));
	}
	tags
}
