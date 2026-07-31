import { Request, Response, Router } from "express";
import { createAuthCode, createTokens, findAuthCode, findClientByClient_Id, findToken, findTokenByAcess, findTokenByRefresh, findUserById, registerClient, revokeToken, useAuthCode } from "../services/auth.service";
import crypto from 'crypto'
import bcrypt from 'bcrypt'
import jwt from 'jsonwebtoken'
import { requireAuth } from "../middleware/requireAuth";
import { JwtPayload } from "../types";

const router = Router()

function escapeHtml(value: string): string {
    return value
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;')
}

function describeScope(scope: string): { title: string; detail: string } {
    const normalized = scope.toLowerCase()
    const descriptions: Record<string, { title: string; detail: string }> = {
        read: {
            title: 'View your basic profile info',
            detail: 'See your email address and account details',
        },
        write: {
            title: 'Edit your account data',
            detail: 'Make changes to information associated with your account',
        },
        profile: {
            title: 'See your personal info',
            detail: 'Including your name and email address',
        },
        email: {
            title: 'See your email address',
            detail: 'View the email associated with your Kobi Account',
        },
        offline_access: {
            title: 'Stay signed in',
            detail: 'Access your data when you are not actively using the app',
        },
    }
    return (
        descriptions[normalized] ?? {
            title: `Access your data (${scope})`,
            detail: 'Use this permission as described by the application',
        }
    )
}

function renderConsentScreen(options: {
    clientName: string
    clientId: string
    redirectUri: string
    scope: string
    userId: string
    userEmail?: string
    authorizeUrl: string
}): string {
    const { clientName, clientId, redirectUri, scope, userId, userEmail, authorizeUrl } = options
    const scopes = scope.split(/\s+/).filter(Boolean)
    const scopeList = scopes.length ? scopes : [scope]
    const scopeItems = scopeList
        .map((item) => {
            const { title, detail } = describeScope(item)
            return `
            <li class="scope-item">
                <span class="scope-icon" aria-hidden="true">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
                        <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 15l-4-4 1.41-1.41L11 14.17l6.59-6.59L19 9l-8 8z" fill="currentColor"/>
                    </svg>
                </span>
                <span class="scope-text">
                    <span class="scope-title">${escapeHtml(title)}</span>
                    <span class="scope-detail">${escapeHtml(detail)}</span>
                </span>
            </li>`
        })
        .join('')
    const denyUrl = `${escapeHtml(redirectUri)}?error=access_denied`
    const accountLabel = userEmail || 'Kobi Account'
    const avatarLetter = escapeHtml((userEmail || clientName || 'K').charAt(0).toUpperCase())
    const clientInitial = escapeHtml(clientName.charAt(0).toUpperCase() || 'A')

    return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Sign in with Kobi — ${escapeHtml(clientName)}</title>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet" />
    <style>
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

        :root {
            --kobi-blue: #1a73e8;
            --kobi-blue-hover: #1765cc;
            --kobi-blue-soft: #e8f0fe;
            --ink: #202124;
            --muted: #5f6368;
            --line: #dadce0;
            --surface: #ffffff;
            --page: #f0f4f9;
        }

        body {
            font-family: "Roboto", "Helvetica Neue", Arial, sans-serif;
            background: var(--page);
            color: var(--ink);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 1.5rem;
            line-height: 1.5;
        }

        .dialog {
            width: 100%;
            max-width: 450px;
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: 8px;
            box-shadow: 0 1px 3px rgba(60, 64, 67, 0.15), 0 4px 8px rgba(60, 64, 67, 0.1);
            padding: 40px 40px 28px;
        }

        .brand {
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 28px;
        }

        .brand-mark {
            width: 28px;
            height: 28px;
            border-radius: 6px;
            background: linear-gradient(135deg, #1a73e8 0%, #34a853 45%, #fbbc04 75%, #ea4335 100%);
            display: grid;
            place-items: center;
            color: #fff;
            font-size: 0.85rem;
            font-weight: 700;
            letter-spacing: -0.03em;
            flex-shrink: 0;
        }

        .brand-name {
            font-size: 1.125rem;
            font-weight: 500;
            color: var(--ink);
            letter-spacing: -0.01em;
        }

        .brand-name span {
            color: var(--kobi-blue);
            font-weight: 700;
        }

        h1 {
            font-size: 1.5rem;
            font-weight: 400;
            line-height: 1.35;
            margin-bottom: 1.25rem;
            color: var(--ink);
        }

        h1 strong {
            font-weight: 500;
        }

        .account-chip {
            display: inline-flex;
            align-items: center;
            gap: 10px;
            max-width: 100%;
            padding: 4px 12px 4px 4px;
            border: 1px solid var(--line);
            border-radius: 999px;
            margin-bottom: 1.75rem;
            background: #fff;
        }

        .avatar {
            width: 28px;
            height: 28px;
            border-radius: 50%;
            background: #7b83eb;
            color: #fff;
            display: grid;
            place-items: center;
            font-size: 0.8125rem;
            font-weight: 500;
            flex-shrink: 0;
        }

        .account-email {
            font-size: 0.875rem;
            color: var(--ink);
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }

        .client-row {
            display: flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 1.5rem;
            padding-bottom: 1.25rem;
            border-bottom: 1px solid #f1f3f4;
        }

        .client-icon {
            width: 40px;
            height: 40px;
            border-radius: 50%;
            background: var(--kobi-blue-soft);
            color: var(--kobi-blue);
            display: grid;
            place-items: center;
            font-size: 1rem;
            font-weight: 500;
            flex-shrink: 0;
        }

        .client-meta {
            min-width: 0;
        }

        .client-meta .label {
            font-size: 0.75rem;
            color: var(--muted);
            margin-bottom: 2px;
        }

        .client-meta .name {
            font-size: 0.9375rem;
            font-weight: 500;
            color: var(--ink);
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }

        .section-label {
            font-size: 0.875rem;
            font-weight: 500;
            color: var(--ink);
            margin-bottom: 0.75rem;
        }

        .scope-list {
            list-style: none;
            display: flex;
            flex-direction: column;
            gap: 1rem;
            margin-bottom: 1.5rem;
        }

        .scope-item {
            display: flex;
            align-items: flex-start;
            gap: 12px;
        }

        .scope-icon {
            color: var(--muted);
            margin-top: 2px;
            flex-shrink: 0;
        }

        .scope-text {
            display: flex;
            flex-direction: column;
            gap: 2px;
        }

        .scope-title {
            font-size: 0.875rem;
            font-weight: 500;
            color: var(--ink);
        }

        .scope-detail {
            font-size: 0.8125rem;
            color: var(--muted);
        }

        .disclaimer {
            font-size: 0.8125rem;
            color: var(--muted);
            margin-bottom: 1.75rem;
            line-height: 1.45;
        }

        .disclaimer a {
            color: var(--kobi-blue);
            text-decoration: none;
            font-weight: 500;
        }

        .disclaimer a:hover {
            text-decoration: underline;
        }

        .actions {
            display: flex;
            justify-content: flex-end;
            align-items: center;
            gap: 0.5rem;
            flex-wrap: wrap;
        }

        .actions form {
            margin: 0;
        }

        .btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-width: 88px;
            height: 36px;
            padding: 0 24px;
            border-radius: 4px;
            font-family: inherit;
            font-size: 0.875rem;
            font-weight: 500;
            text-decoration: none;
            cursor: pointer;
            border: none;
            transition: background 0.15s ease, box-shadow 0.15s ease;
        }

        .btn-cancel {
            background: transparent;
            color: var(--kobi-blue);
        }

        .btn-cancel:hover {
            background: var(--kobi-blue-soft);
        }

        .btn-continue {
            background: var(--kobi-blue);
            color: #ffffff;
        }

        .btn-continue:hover {
            background: var(--kobi-blue-hover);
            box-shadow: 0 1px 2px rgba(60, 64, 67, 0.3), 0 1px 3px 1px rgba(60, 64, 67, 0.15);
        }

        .footer-note {
            margin-top: 1.5rem;
            padding-top: 1rem;
            border-top: 1px solid #f1f3f4;
            font-size: 0.75rem;
            color: #80868b;
            text-align: center;
        }

        @media (max-width: 480px) {
            .dialog {
                padding: 28px 24px 20px;
                border: none;
                box-shadow: none;
                border-radius: 0;
                max-width: none;
                min-height: 100vh;
            }

            body {
                padding: 0;
                align-items: stretch;
            }

            h1 {
                font-size: 1.25rem;
            }
        }
    </style>
</head>
<body>
    <main class="dialog">
        <div class="brand">
            <div class="brand-mark" aria-hidden="true">K</div>
            <div class="brand-name">Sign in with <span>Kobi</span></div>
        </div>

        <h1><strong>${escapeHtml(clientName)}</strong> wants to access your Kobi Account</h1>

        <div class="account-chip" title="${escapeHtml(accountLabel)}">
            <div class="avatar" aria-hidden="true">${avatarLetter}</div>
            <span class="account-email">${escapeHtml(accountLabel)}</span>
        </div>

        <div class="client-row">
            <div class="client-icon" aria-hidden="true">${clientInitial}</div>
            <div class="client-meta">
                <div class="label">Requesting access</div>
                <div class="name">${escapeHtml(clientName)}</div>
            </div>
        </div>

        <p class="section-label">This will allow ${escapeHtml(clientName)} to:</p>
        <ul class="scope-list">${scopeItems}</ul>

        <p class="disclaimer">
            Make sure you trust ${escapeHtml(clientName)} before continuing.
            You may be sharing sensitive info with this site or app.
            You can remove access anytime from your Kobi Account settings.
        </p>

        <div class="actions">
            <a href="${denyUrl}" class="btn btn-cancel">Cancel</a>
            <form method="POST" action="${escapeHtml(authorizeUrl)}">
                <input type="hidden" name="client_id" value="${escapeHtml(clientId)}" />
                <input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}" />
                <input type="hidden" name="scope" value="${escapeHtml(scope)}" />
                <input type="hidden" name="user_id" value="${escapeHtml(userId)}" />
                <button type="submit" class="btn btn-continue">Continue</button>
            </form>
        </div>

        <p class="footer-note">Kobi Auth · Built by Kobi</p>
    </main>
</body>
</html>`
}


router.post('/register', async (req:Request, res:Response)=>{
    const {name, redirect_uri} = req.body

    if (!name || !redirect_uri) {
        return res.status(400).json({message: 'Missing required values: name, redirect_uri'})
    }

    const data = await registerClient(name, redirect_uri)

    res.status(201).json({message:'Success', data})
})


router.get('/authorize', async (req:Request, res:Response)=>{
    const {client_id, redirect_uri, scope} = req.query

    if(!client_id || !redirect_uri || !scope){
        return res.status(400).json({message:'Missing required values: client_id, redirect_uri, scope'})
    }

    const client = await findClientByClient_Id(client_id as string)

    if (!client){
        return res.status(404).json({message:'Client not found'})
    }

    // check redirect uri matches client redirect in db
    if(client.redirect_uri !== redirect_uri){
        return res.status(400).json({message:'Mismatch in redirect_uri'})
    }

    const userId = process.env.USER_ID!
    const user = await findUserById(userId)

    res.status(200).send(
        renderConsentScreen({
            clientName: client.name,
            clientId: client_id as string,
            redirectUri: redirect_uri as string,
            scope: scope as string,
            userId,
            userEmail: user?.email,
            authorizeUrl: 'http://localhost:3000/api/v1/authorize',
        })
    )
})


router.post('/authorize', async (req:Request, res:Response)=>{
    const {client_id, redirect_uri, scope, user_id} = req.body

    if (!client_id || !redirect_uri || !scope || !user_id){
        return res.status(400).json({message: 'Missing required values: client_id, redirect_uri, scope, user_id'})
    }

    const client = await findClientByClient_Id(client_id)
    if (!client) {
        return res.status(404).json({ message: 'Client not found' })
    }

    // generate auth code and expiry date
    const code = crypto.randomBytes(32).toString('hex')
    const expires_at = new Date(Date.now() + 60000)

    // store code and expiry with other data
    const authCodeInput ={
        client_id: client.id,
        user_id,
        code,
        expires_at,
        is_used: false,
        scope
    }
   await createAuthCode(authCodeInput)

   res.redirect(`${redirect_uri}?code=${code}`)
})


router.post('/token', async (req:Request, res:Response) =>{
    const {grant_type, code, client_id, client_secret, redirect_uri, token} = req.body

    if (!grant_type || !client_id || !client_secret){
        return res.status(400).json({message: 'Missing required values: grant_type, client_id, client_secret'})
    }
    
    const client = await findClientByClient_Id(client_id)
   
    if(!client){
        return res.status(404).json({message:'Client not found'})
    }
    
    const isValid = await bcrypt.compare(client_secret, client.client_secret)

    if(!isValid){
        return res.status(401).json({message:'Invalid client secret'})
    }

    if (grant_type !== 'authorization_code' && grant_type !== 'refresh_token' && grant_type !== 'client_credentials') {
        return res.status(400).json({ message: 'Unsupported grant_type' })
    }

    switch(grant_type){
        case 'authorization_code':{

            if (!code || !redirect_uri){
                return res.status(400).json({message: 'Missing required values: code, redirect_uri'})
            }
            

            if (redirect_uri !== client.redirect_uri) {
                return res.status(400).json({ message: 'redirect_uri mismatch' })
            }

            const auth_code = await findAuthCode(code)

            if (!auth_code || auth_code.is_used || auth_code.client_id !== client.id || auth_code.expires_at < new Date()){
                return res.status(404).json({message:'Invalid or missing authorization code'})
            }

            // marking code as used
            await useAuthCode(auth_code.id)
            
            // generating access token and refresh token
             const access_token = jwt.sign({user_id: auth_code.user_id, client_id: client.id, scope: auth_code.scope}, process.env.JWT_SECRET!, {expiresIn:'15m'})
        
             const refresh_token = jwt.sign({user_id: auth_code.user_id, client_id: client.id, scope: auth_code.scope}, process.env.JWT_SECRET!, {expiresIn:'1d'})

             // storing the tokens
            const payload = {
                access_token,
                refresh_token,
                client_id: client.id,
                user_id: auth_code.user_id,
                scope: auth_code.scope,
                access_token_expires_at: new Date(Date.now() + 900000),
                refresh_token_expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000),
                is_revoked: false
            }

            await createTokens(payload)

            res.status(201).json({access_token, refresh_token})
            break;
        }

        case 'refresh_token':
            if (!token){
                return res.status(401).json({message:'Missing token'})
            }

            try {
                
                const parsed_token = jwt.verify(token, process.env.JWT_SECRET!) as JwtPayload

                // fetch refresh token
                const token_from_db = await findTokenByRefresh(token)

                if (!token_from_db){
                    return res.status(401).json({message:'Refresh token not found'})
                }

                // verify if refresh token is_revoked
                if(token_from_db.is_revoked){
                    // a reuse detected, revoke family chain (re-auth)
                    return res.status(401).json({message:'Unauthenticated'})
                }

                // revoke refresh token if valid and issue new ones
                await revokeToken(token_from_db.id)

                // create new access token and refresh token family
                const access_token = jwt.sign({user_id: parsed_token.user_id, client_id: client.id, scope: parsed_token.scope}, process.env.JWT_SECRET!, {expiresIn:'15m'})
        
                const refresh_token = jwt.sign({user_id: parsed_token.user_id, client_id: client.id, scope: parsed_token.scope}, process.env.JWT_SECRET!, {expiresIn:'1d'})

                // storing the tokens
                const payload = {
                    access_token,
                    refresh_token,
                    client_id: client.id,
                    user_id: parsed_token.user_id,
                    scope: parsed_token.scope,
                    access_token_expires_at: new Date(Date.now() + 900000),
                    refresh_token_expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000),
                    is_revoked: false
                }

                await createTokens(payload)

                res.status(201).json({access_token, refresh_token})
            
            } catch (error) {
                return res.status(401).json({ message: 'Invalid or expired refresh token' })
            }

            break;
        
        case 'client_credentials':{
            // generate tokens
            const access_token = jwt.sign({client_id:client.id, scope:'read'}, process.env.JWT_SECRET!,{expiresIn:'15m'})

            // storing the tokens
            const payload = {
                access_token,
                client_id: client.id,
                refresh_token:'',
                scope: 'read',
                access_token_expires_at: new Date(Date.now() + 900000),
                refresh_token_expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000),
                is_revoked: false
            }

            await createTokens(payload)

            res.status(201).json({access_token})
            break;
        }
        default:
        // default logic
    }

})

router.get('/userinfo',requireAuth, async (req:Request, res:Response)=>{
    const user = req.user

    if(!user){
        return res.status(401).json({message:'Unauthenticated'})
    }

    // get user from database
    const userData = await findUserById(user.user_id ?? "")

    if (!userData){
        return res.status(404).json({message:'User not found'})
    }

    res.status(200).json({message:'User data retrieved', data:userData})
})

router.post('/revoke', async (req:Request, res:Response)=> {
    const {token, client_id, client_secret} = req.body

    if (!token || !client_id || !client_secret){
        return res.status(400).json({message:'Missing required values: token, client_id, client_secret'})
    }

    // verifying client
    const client = await findClientByClient_Id(client_id)
   
    if(!client){
        return res.status(404).json({message:'Client not found'})
    }
    
    const isValid = await bcrypt.compare(client_secret, client.client_secret)

    if(!isValid){
        return res.status(401).json({message:'Invalid client secret'})
    }

    const token_from_db = await findToken(token)

    if(!token_from_db){
        return res.status(404).json({message:'Token not found'})
    }

    // revoke token
    await revokeToken(token_from_db.id)

    res.status(200).json({message:'Token revoked successfully'})
})

export default router